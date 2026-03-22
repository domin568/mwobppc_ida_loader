#IDA Pro loader plugin for Metrowerks PowerPC (MWOBPPC) object files.

import logging
import struct
from dataclasses import dataclass, field
from enum import Enum, IntEnum
from typing import BinaryIO, Callable

import idaapi
import ida_funcs
import ida_ida
import ida_idp
import ida_kernwin
import ida_name
import ida_bytes
import ida_segregs

class _IDAOutputHandler(logging.Handler):

    _LEVEL_PREFIXES = {
        logging.DEBUG:    "[DBG] ",
        logging.INFO:     "[INF] ",
        logging.WARNING:  "[WRN] ",
        logging.ERROR:    "[ERR] ",
        logging.CRITICAL: "[CRT] ",
    }

    def emit(self, record: logging.LogRecord) -> None:
        prefix = self._LEVEL_PREFIXES.get(record.levelno, "")
        try:
            msg = self.format(record)
        except Exception:
            msg = record.getMessage()
        ida_kernwin.msg(f"{prefix}{msg}\n")

def _configure_logging(level: int = logging.WARNING) -> None:
    logger = logging.getLogger(__name__)
    logger.handlers = [
        h for h in logger.handlers
        if type(h).__name__ != "_IDAOutputHandler"
    ]
    handler = _IDAOutputHandler()
    handler.setFormatter(logging.Formatter("%(name)s: %(message)s"))
    logger.addHandler(handler)
    logger.setLevel(level)

def set_log_level(level: str | int = "DEBUG") -> None:

    numeric = (
        getattr(logging, level.upper(), logging.DEBUG)
        if isinstance(level, str)
        else level
    )
    logging.getLogger(__name__).setLevel(numeric)
    ida_kernwin.msg(f"[mwobppc] log level → {logging.getLevelName(numeric)}\n")

log = logging.getLogger(__name__)
_configure_logging(logging.DEBUG)

MWOBPPC_MAGIC = b"MWOBPPC"
MWOBPPC_FORMAT_NAME = "Metrowerks PPC Object"
CODE_SEG_OFF = 0
_OPCODE_BASE = ord("g")

# Cross-TOC indirect-call glue (.__ptr_glue / _ptrgl):
_PTR_GLUE_BYTES = bytes([
    0x80, 0x0C, 0x00, 0x00, #   lwz    r0, 0(r12)        # load code address from descriptor
    0x90, 0x41, 0x00, 0x14, #   stw    r2, 0x14(r1)      # save caller's TOC on stack
    0x7C, 0x09, 0x03, 0xA6, #   mtctr  r0                # target → CTR
    0x80, 0x4C, 0x00, 0x04, #   lwz    r2, 4(r12)        # load callee's TOC from descriptor
    0x4E, 0x80, 0x04, 0x20, #   bctr                     # branch via CTR
])

# Per-import GL stub template — 24 bytes (``gluecode_1749`` in the linker).
# The linker's ``findglueroutine`` creates one of these for every cross-TOC
# imported function.  The first instruction's d-field (lower 16 bits) is a
# placeholder that gets patched with the TOC-relative offset of the
# stub's private TC entry (reloc type 0xD in ``linkmodule``).
_GL_STUB_TEMPLATE = bytes([
    0x81, 0x82, 0x00, 0x00, #   lwz    r12, 0(r2)        # TOC offset patched after layout
    0x90, 0x41, 0x00, 0x14, #   stw    r2, 0x14(r1)      # save caller's TOC on stack
    0x80, 0x0C, 0x00, 0x00, #   lwz    r0, 0(r12)        # load code addr from descriptor
    0x80, 0x4C, 0x00, 0x04, #   lwz    r2, 4(r12)        # load callee's TOC from descriptor
    0x7C, 0x09, 0x03, 0xA6, #   mtctr  r0                # target → CTR
    0x4E, 0x80, 0x04, 0x20, #   bctr                     # branch via CTR
])

# Inline thunk glue — 20 bytes (``thunkgluecode_1715`` in the linker).
# ``rewritethunkintoglueroutine`` replaces the final ``b .__ptr_glue``
# (4 bytes) of a compiler-emitted thunk with these 20 bytes, yielding a
# self-contained cross-TOC stub without the shared ``.__ptr_glue``.
_THUNK_GLUE_TEMPLATE = bytes([
    0x90, 0x41, 0x00, 0x14, #   stw    r2, 0x14(r1)      # save caller's TOC on stack
    0x80, 0x0C, 0x00, 0x00, #   lwz    r0, 0(r12)        # load code addr from descriptor
    0x80, 0x4C, 0x00, 0x04, #   lwz    r2, 4(r12)        # load callee's TOC from descriptor
    0x7C, 0x09, 0x03, 0xA6, #   mtctr  r0                # target → CTR
    0x4E, 0x80, 0x04, 0x20, #   bctr                     # branch via CTR
])

LINKER_STUBS: dict[str, bytes] = {
    ".__ptr_glue": _PTR_GLUE_BYTES,
}

SECTION_CLASSES: tuple[str, ...] = (
    "PR",   #0
    "RO",   #1
    "DB",   #2
    "TC",   #3
    "UA",   #4
    "RW",   #5
    "GL",   #6
    "XO",   #7
    "SV",   #8
    "BS",   #9
    "DS",   #10
    "UC",   #11
    "TI",   #12
    "TB",   #13
    "???",  #14
    "TC0",  #15
    "TD",   #16
    "NL",   #17
    "LZ",   #18
    "ST",   #19
    "PST",  #20
    "XC",   #21
    "TT",   #22
    "TX",   #23
    "CSTR", #24
)

SECTION_CLASS_DESCRIPTIONS: dict[str, str] = {
    "PR":   "Procedure",                   # Procedure code — normal function bodies
    "RO":   "Read-Only",                   # Read-only data — const globals, float constant pools
    "DB":   "Debug",                       # Debug info
    "TC":   "TOC Entry",                   # 4-byte r2-relative TOC slot for code references (lwz rX, sym@toc(r2))
    "UA":   "Unclassified",                # Absolute-addressed data not fitting other classes
    "RW":   "Read-Write",                  # Read-write initialized data — mutable globals, vtables
    "GL":   "Global Linkage Import Stub",  # Global linkage code — cross-TOC import glue stubs
    "XO":   "Extended Offset",             # External-only symbols
    "SV":   "Supervisor",                  # Privileged code
    "BS":   "BSS",                         # Zero-initialized uninitialized data
    "DS":   "Descriptors",                 # Descriptors — {code_addr, toc_anchor} pairs
    "UC":   "Unnamed Common",
    "TI":   "Exception Index",             # Per-function exception range lookup 3 DWORDs (va, 0x8... size, exception data)
    "TB":   "Exception Table",             # Handler dispatch records
    "???":  "Unknown/reserved",
    "TC0":  "TOC0 Anchor",                 # The r2 base value; zero-size symbol marking the TOC origin
    "TD":   "TOC Data",                    # Larger data objects addressed via the TOC (r2 ± 32KB)
    "NL":   "No-Load",                     # Metadata sections
    "LZ":   "Lazy",                        # Lazily-bound imports
    "ST":   "String Table",
    "PST":  "Pascal String Table",
    "XC":   "Exception Ctrl",
    "TT":   "Traceback Table",             # Function metadata after the blr
    "TX":   "Extended TB",                 # Extra traceback / HA/LO reloc targets for imports
    "CSTR": "C String",                    # C string literal pool
}

# Section classes that live in the TOC-addressable region (r2-relative).
# TC entries are 4-byte pointer slots; TD is larger TOC-addressed data;
# TC0 is the zero-size TOC anchor symbol.
TOC_CLASSES: frozenset[str] = frozenset({"TC", "TC0", "TD"})

# Initialised-data section classes that the PEF linker places inside the
# CODE section (not the DATA section).  From buildcodesection / assignaddresses:
#   CODE = PR(0) → GL(7) → XO(8) → SV(9) → TI(10) → RO(12)
CODE_DATA_CLASSES: frozenset[str] = frozenset({"TI", "RO", "TT"})

# ── ordering within each PEF section (matching assignaddresses) ───────
_CODE_ENTRY_ORDER: dict[str, int] = {"PR": 0, "GL": 1, "XO": 2, "SV": 3}
_CODE_DATA_ORDER:  dict[str, int] = {"TI": 0, "RO": 1, "TT": 2}
_TOC_ORDER:        dict[str, int] = {"TC": 0, "TC0": 1, "TD": 2}
_DATA_ORDER:       dict[str, int] = {"DS": 0, "UA": 1, "TB": 2, "RW": 3, "CSTR": 4}

class SymbolScope(Enum):
    LOCAL = 0
    GLOBAL = 1

class RelocationType(Enum):
    #XCOFF relocation types used by the Metrowerks PPC linker.
    TOC_D16    = 0  # R_TOC  — 16-bit TOC-relative d-field  (lwz rX, sym@toc(r2))
    TOC_D16_IL = 1  # R_GL   — 16-bit global-linkage inline (import stub sequences)
    BRANCH_24  = 2  # R_BR   — 24-bit branch offset for b/bl ((target−PC)>>2, signed)
    ABS_32     = 3  # R_POS  — 32-bit absolute address in a data word
    RL_32      = 4  # R_RL   — 32-bit relocatable-load (code ptr in DS descriptor)
    REL_16     = 5  # R_REL  — 16-bit PC-relative signed offset
    HA_16      = 6  # R_HA   — High-adjusted 16-bit: upper half +1 if lo-bit15 set
                    #           (addis rX, rY, sym@ha)
    LO_16      = 7  # R_LO   — Low 16-bit: lower half of address
                    #           (addi/lwz/stw rX, sym@l(rY))
    HA_16_IL   = 8  # R_HA inline variant (HA/LO pair within instruction stream)
    LO_16_IL   = 9  # R_LO inline variant

class DataKind(Enum):
    UNINITIALIZED = 0
    INITIALIZED = 1

class HunkType(IntEnum):
    START            = 0   # Eg
    END              = 1   # Eh
    SEGMENT          = 2   # Ei
    LOCAL_CODE       = 3   # Ej
    GLOBAL_CODE      = 4   # Ek
    LOCAL_UDATA      = 5   # El
    GLOBAL_UDATA     = 6   # Em
    LOCAL_IDATA      = 7   # En
    GLOBAL_IDATA     = 8   # Eo
    GLOBAL_ENTRY     = 9   # Ep
    LOCAL_ENTRY      = 10  # Eq
    IMPORT           = 11  # Er
    XREF_16BIT       = 12  # Es
    XREF_16BIT_IL    = 13  # Et
    XREF_24BIT       = 14  # Eu
    XREF_32BIT       = 15  # Ev
    XREF_32BIT_RL    = 16  # Ew
    DEINIT_CODE      = 17  # Ex
    LIBRARY_BREAK    = 18  # Ey
    IMPORT_CONTAINER = 19  # Ez
    SOURCE_BREAK     = 20  # E{
    XREF_16BIT_REL   = 21  # E|
    METHOD_REF       = 22  # E}
    CLASS_DEF        = 23  # E~
    FORCE_ACTIVE     = 24  # E\x7f
    XREF_HA_16BIT    = 25  # E\x80
    XREF_LO_16BIT    = 26  # E\x81
    XREF_HA_16BIT_IL = 27  # E\x82
    XREF_LO_16BIT_IL = 28  # E\x83

LOAD_HUNKS: set[HunkType] = {
    HunkType.LOCAL_CODE,
    HunkType.GLOBAL_CODE,
    HunkType.LOCAL_UDATA,
    HunkType.GLOBAL_UDATA,
    HunkType.LOCAL_IDATA,
    HunkType.GLOBAL_IDATA,
}

CODE_HUNKS: set[HunkType] = {
    HunkType.LOCAL_CODE,
    HunkType.GLOBAL_CODE,
}

DATA_HUNKS: set[HunkType] = {
    HunkType.LOCAL_UDATA,
    HunkType.GLOBAL_UDATA,
    HunkType.LOCAL_IDATA,
    HunkType.GLOBAL_IDATA,
}

@dataclass(frozen=True)
class ImportEntry:
    name: str
    section_class: str

@dataclass(frozen=True)
class RelocationEntry:
        name: str
        offset: int
        type: RelocationType
        section_class: str

@dataclass(frozen=False)
class CodeEntry:
    name: str
    offsetInFile: int
    va : int
    size: int
    scope: SymbolScope
    section_class: str
    relocations: list[RelocationEntry] = field(default_factory=list)

@dataclass(frozen=False)
class DataEntry:
    name: str
    offsetInFile: int
    va : int
    size: int
    scope: SymbolScope
    kind: DataKind
    section_class: str
    relocations: list[RelocationEntry] = field(default_factory=list)

@dataclass(frozen=True)
class FileHeader:
    magic: bytes
    version: int
    flags: int
    code_size: int
    data_size: int
    unk_container: int
    unk2: int
    header_size: int
    file_path_offset: int
    obj_offset: int
    obj_file_size: int

@dataclass(frozen=True)
class ObjectHeader:
    magic: bytes
    unk: int
    obj_size: int
    obj_size_with_header: int
    symbol_count: int
    unk6: int
    unk7: int
    code_size: int
    udata_size: int
    idata_size: int
    toc_size: int

@dataclass
class ObjectFile:
    code: list[CodeEntry] = field(default_factory=list)
    data: list[DataEntry] = field(default_factory=list)
    imports: list[ImportEntry] = field(default_factory=list)

@dataclass
class GLStubEntry:
    """Synthetic per-import GL stub created by the loader, mirroring
    the Metrowerks linker's ``findglueroutine``.

    Each stub is a 24-byte cross-TOC call sequence placed in the CODE
    segment (section class GL, sort class 7) and a private 4-byte TC
    entry in the TOC that points at the import's descriptor / EXTERN slot.
    """
    import_name: str      # original import name  (e.g. ".Gestalt")
    base_name: str        # without leading dot   (e.g. "Gestalt")
    tc_name: str          # synthetic TC name      (e.g. "TC_.Gestalt")
    stub_va: int = 0      # filled during segment mapping
    tc_va: int = 0        # filled during segment mapping

def _read_struct(fmt: str, stream: BinaryIO) -> tuple:
    size = struct.calcsize(fmt)
    raw = stream.read(size)
    if len(raw) < size:
        raise EOFError(f"Expected {size} bytes, got {len(raw)}")
    return struct.unpack(fmt, raw)

def _read_cstring(stream: BinaryIO) -> str:
    buf = bytearray()
    while True:
        ch = stream.read(1)
        if not ch or ch == b"\x00":
            break
        buf += ch
    return buf.decode(errors="ignore")

def _skip_alignment(stream: BinaryIO, size: int) -> None:
    padding = (-size) & 3
    if padding:
        stream.read(padding)

def _resolve_section_class(index: int) -> str:
    if 0 <= index < len(SECTION_CLASSES):
        return SECTION_CLASSES[index]
    return f"UNK_{index}"

def _describe_section_class(cls: str) -> str:
    return SECTION_CLASS_DESCRIPTIONS.get(cls, f"Unknown class '{cls}'")

def _parse_file_header(stream: BinaryIO) -> FileHeader:
    magic, version, flags, code_size, data_size, unk_container = (
        _read_struct(">8sIIIII", stream)
    )
    unk2, header_size, file_path_offset, obj_offset, obj_file_size = (
        _read_struct(">IIIII", stream)
    )
    return FileHeader(
        magic=magic, version=version, flags=flags,
        code_size=code_size, data_size=data_size,
        unk_container=unk_container, unk2=unk2,
        header_size=header_size,
        file_path_offset=file_path_offset,
        obj_offset=obj_offset, obj_file_size=obj_file_size,
    )

def _parse_object_header(stream: BinaryIO) -> ObjectHeader:
    (
        magic, unk, obj_size, obj_size_with_header, symbol_count,
        unk6, unk7, code_size, udata_size, idata_size, toc_size,
    ) = _read_struct(">4sIIIIIIIIII", stream)
    return ObjectHeader(
        magic=magic, unk=unk, obj_size=obj_size,
        obj_size_with_header=obj_size_with_header,
        symbol_count=symbol_count, unk6=unk6, unk7=unk7,
        code_size=code_size, udata_size=udata_size,
        idata_size=idata_size, toc_size=toc_size,
    )

NameEntry = tuple[bytes, str]

def _parse_name_table(stream: BinaryIO, offset: int) -> list[NameEntry]:
    stream.seek(offset)
    names: list[NameEntry] = []
    while True:
        header = stream.read(2)
        if len(header) < 2:
            break
        names.append((header, _read_cstring(stream)))
    return names

class HunkParser:

    def __init__(self, stream: BinaryIO, names: list[NameEntry]) -> None:
        self._stream = stream
        self._names = names
        self._result = ObjectFile()
        self._dispatch = self._build_dispatch_table()
        self._last_load_hunk_type: HunkType = None

    @property
    def result(self) -> ObjectFile:
        return self._result

    def _resolve_name(self, one_based_index: int) -> str:
        return self._names[one_based_index - 1][1]

    def _parse_code(self, scope: SymbolScope) -> None:
        class_idx, align, name_idx, code_size, _unk1, _unk2 = (
            _read_struct(">BBIIII", self._stream)
        )
        section_class = _resolve_section_class(class_idx)
        name = self._resolve_name(name_idx)

        self._result.code.append(CodeEntry(
            name=name,
            offsetInFile=self._stream.tell(),
            va = 0, # not known yet
            size=code_size,
            scope=scope,
            section_class=section_class,
        ))

        self._stream.read(code_size)
        _skip_alignment(self._stream, code_size)

        log.debug("CODE  scope=%s align=%d class=%s (%s) name=%s size=0x%x",
                  scope.name, align, section_class, _describe_section_class(section_class), name, code_size)

    def _parse_initialized_data(self, scope: SymbolScope) -> None:
        class_idx, align, name_idx, data_size, _unk2, _unk3 = (
            _read_struct(">BBIIII", self._stream)
        )
        section_class = _resolve_section_class(class_idx)
        name = self._resolve_name(name_idx)

        self._result.data.append(DataEntry(
            name=name,
            offsetInFile=self._stream.tell(),
            va = 0, # not known yet
            size=data_size,
            scope=scope,
            kind=DataKind.INITIALIZED,
            section_class=section_class,
        ))

        self._stream.read(data_size)         # skip past actual data bytes
        _skip_alignment(self._stream, data_size)

        log.debug("IDATA scope=%s align=%d class=%s (%s) name=%s size=0x%x",
                  scope.name, align, section_class, _describe_section_class(section_class), name, data_size)

    def _parse_uninitialized_data(self, scope: SymbolScope) -> None:
        class_idx, align, name_idx, data_size, _unk2, _unk3 = (
            _read_struct(">BBIIII", self._stream)
        )
        section_class = _resolve_section_class(class_idx)
        name = self._resolve_name(name_idx)

        self._result.data.append(DataEntry(
            name=name,
            offsetInFile=0,
            va = 0, # not known yet
            size=data_size,
            scope=scope,
            kind=DataKind.UNINITIALIZED,
            section_class=section_class,
        ))

        log.debug("UDATA scope=%s align=%d class=%s (%s) name=%s size=0x%x",
                  scope.name, align, section_class, _describe_section_class(section_class), name, data_size)

    def _parse_xref(self, reloc_type: RelocationType) -> None:
        class_idx, _unk, name_idx, offset = (
            _read_struct(">BBII", self._stream)
        )
        section_class = _resolve_section_class(class_idx)
        name = self._resolve_name(name_idx)

        if (self._last_load_hunk_type in CODE_HUNKS):
            self._result.code[-1].relocations.append(RelocationEntry(
                name=name,
                offset=offset,
                type=reloc_type,
                section_class=section_class,
            ))
        elif (self._last_load_hunk_type in DATA_HUNKS):
            self._result.data[-1].relocations.append(RelocationEntry(
                name=name,
                offset=offset,
                type=reloc_type,
                section_class=section_class,
            ))

        log.debug("XREF  offset=0x%x class=%s (%s) name=%s type=%s",
                  offset, section_class, _describe_section_class(section_class), name, reloc_type.name)

    def _parse_import(self) -> None:
        class_idx, _unk, name_idx = _read_struct(">BBI", self._stream)
        section_class = _resolve_section_class(class_idx)
        name = self._resolve_name(name_idx)
        self._result.imports.append(ImportEntry(
            name=name,
            section_class=section_class,
        ))
        log.debug("IMPORT class=%s (%s) name=%s",
                  section_class, _describe_section_class(section_class), name)

    def _parse_method_ref(self) -> None:
        """METHOD_REF ('E}') — variable length.

        Layout (after 2-byte opcode already consumed):
            4 bytes  name index
            2 bytes  ref count
            2 bytes  unknown
            count×2  method reference indices
        """
        name_idx, count, _unk = _read_struct(">IHH", self._stream)
        if count > 0:
            self._stream.read(count * 2)
        log.debug("METHOD_REF name=%s count=%d",
                  self._resolve_name(name_idx), count)

    def _parse_class_def(self) -> None:
        """CLASS_DEF ('E~') — variable length.

        Layout (after 2-byte opcode already consumed):
            4 bytes  name index
            2 bytes  unknown
            2 bytes  base class count  (signed 16-bit)
            count×8  base class entries  {4 name_idx, 4 bias}
        """
        name_idx, _unk, count = _read_struct(">IHh", self._stream)
        if count > 0:
            self._stream.read(count * 8)
        log.debug("CLASS_DEF name=%s bases=%d",
                  self._resolve_name(name_idx), count)

    def _skip_two_bytes(self) -> None:
        self._stream.read(2)

    def _skip(self, n: int) -> None:
        self._stream.read(n)

    @staticmethod
    def _noop() -> None:
        pass

    def _build_dispatch_table(self) -> dict[HunkType, Callable[[], None]]:
        xref_map: dict[HunkType, RelocationType] = {
            HunkType.XREF_16BIT:       RelocationType.TOC_D16,
            HunkType.XREF_16BIT_IL:    RelocationType.TOC_D16_IL,
            HunkType.XREF_24BIT:       RelocationType.BRANCH_24,
            HunkType.XREF_32BIT:       RelocationType.ABS_32,
            HunkType.XREF_32BIT_RL:    RelocationType.RL_32,
            HunkType.XREF_16BIT_REL:   RelocationType.REL_16,
            HunkType.XREF_HA_16BIT:    RelocationType.HA_16,
            HunkType.XREF_LO_16BIT:    RelocationType.LO_16,
            HunkType.XREF_HA_16BIT_IL: RelocationType.HA_16_IL,
            HunkType.XREF_LO_16BIT_IL: RelocationType.LO_16_IL,
        }
        noop = self._noop
        table: dict[HunkType, Callable[[], None]] = {
            HunkType.START:            lambda: self._skip(2),
            HunkType.END:              lambda: self._skip(2),
            HunkType.SEGMENT:          lambda: self._skip(6),
            HunkType.LOCAL_CODE:       lambda: self._parse_code(SymbolScope.LOCAL),
            HunkType.GLOBAL_CODE:      lambda: self._parse_code(SymbolScope.GLOBAL),
            HunkType.LOCAL_UDATA:      lambda: self._parse_uninitialized_data(SymbolScope.LOCAL),
            HunkType.GLOBAL_UDATA:     lambda: self._parse_uninitialized_data(SymbolScope.GLOBAL),
            HunkType.LOCAL_IDATA:      lambda: self._parse_initialized_data(SymbolScope.LOCAL),
            HunkType.GLOBAL_IDATA:     lambda: self._parse_initialized_data(SymbolScope.GLOBAL),
            HunkType.GLOBAL_ENTRY:     lambda: self._skip(18),
            HunkType.LOCAL_ENTRY:      lambda: self._skip(18),
            HunkType.IMPORT:           lambda: self._parse_import(),
            HunkType.LIBRARY_BREAK:    lambda: self._skip(2),
            HunkType.IMPORT_CONTAINER: lambda: self._skip(18),
            HunkType.SOURCE_BREAK:     lambda: self._skip(10),
            HunkType.DEINIT_CODE:      noop,
            HunkType.METHOD_REF:       lambda: self._parse_method_ref(),
            HunkType.CLASS_DEF:        lambda: self._parse_class_def(),
            HunkType.FORCE_ACTIVE:     lambda: self._skip(2),
        }
        for hunk, reloc in xref_map.items():
            table[hunk] = (lambda r: lambda: self._parse_xref(r))(reloc)
        return table

    def parse(self, end_offset: int) -> ObjectFile:

        while self._stream.tell() < end_offset:
            opcode = self._stream.read(2)
            if len(opcode) < 2:
                break

            try:
                hunk_type = HunkType(opcode[1] - _OPCODE_BASE)
            except ValueError:
                pos = self._stream.tell() - 2
                raise ValueError(
                    f"Unknown hunk opcode 0x{opcode.hex()} at offset {pos:#x}"
                ) from None

            log.debug("Hunk: %s", hunk_type.name)

            if hunk_type in LOAD_HUNKS:
                self._last_load_hunk_type = hunk_type

            handler = self._dispatch.get(hunk_type)
            if handler is None:
                raise NotImplementedError(
                    f"No handler registered for {hunk_type.name}"
                )
            handler()

        return self._result

def _set_ida_name(ea: int, name: str) -> None:
    try:
        ida_name.set_name(ea, name, ida_name.SN_FORCE)
        return
    except RuntimeError:
        pass

    sanitized = name.lstrip(".")
    if not sanitized:
        sanitized = f"sub_{ea:X}"

    log.warning("set_name(%r) rejected by IDA — retrying as %r", name, sanitized)
    try:
        ida_name.set_name(ea, sanitized, ida_name.SN_FORCE)
    except RuntimeError as exc:
        log.error("set_name(%r) failed: %s", sanitized, exc)

def parse_data_structure(entry : DataEntry, idata_cursor: int):
    if entry.section_class == "TI":
        pass # TODO comment exception index

_THUNK_BRANCH_OPCODE = 0x48000000  # ``b .+0`` placeholder (``is_thunkobject``)

def _is_thunk_object(entry: CodeEntry, li: BinaryIO) -> bool:
    """Detect compiler-emitted thunks (``is_thunkobject`` in the linker).

    A thunk is a code entry whose name begins with ``@`` and whose last
    instruction word is ``0x48000000`` (a ``b .+0`` placeholder that the
    linker will replace).  The linker checks sizes 8, 12, and ≤32.
    """
    if not entry.name.startswith("@"):
        return False
    sz = entry.size
    if sz < 8 or sz > 32 or sz % 4 != 0:
        return False
    # Read the last 4 bytes of the code from the file
    li.seek(entry.offsetInFile + sz - 4)
    raw = li.read(4)
    if len(raw) < 4:
        return False
    last_insn = struct.unpack(">I", raw)[0]
    return last_insn == _THUNK_BRANCH_OPCODE

def _rewrite_thunks(obj_file: ObjectFile, li: BinaryIO) -> list[tuple[CodeEntry, bytes]]:
    """Rewrite compiler-emitted thunks to inline the glue code.

    Mirrors the linker's ``rewritethunkintoglueroutine``: the final
    ``b .__ptr_glue`` (4 bytes) is replaced by the 20-byte
    ``thunkgluecode_1715`` template, making the thunk self-contained.

    Returns a list of (entry, new_bytes) for thunks that were rewritten.
    The caller must write *new_bytes* into the IDA database instead of
    using ``file2base`` for these entries.
    """
    rewritten: list[tuple[CodeEntry, bytes]] = []
    for entry in obj_file.code:
        if not _is_thunk_object(entry, li):
            continue
        # Read original code from the file
        li.seek(entry.offsetInFile)
        original = li.read(entry.size)
        if len(original) < entry.size:
            continue
        # Build new code: original[:-4] + thunkgluecode_1715
        new_code = original[: entry.size - 4] + _THUNK_GLUE_TEMPLATE
        # Update size (original - 4 + 20 = original + 16)
        entry.size = len(new_code)
        # Fix the relocation that targeted .__ptr_glue:
        # change from BRANCH_24 → TOC_D16 and adjust offset to the
        # start of the inlined glue (where the lwz r12 would be in
        # the caller's preceding instruction — the thunk already has
        # its own lwz r12 before the branch, so we only need to
        # remove the .__ptr_glue branch reloc).
        entry.relocations = [
            r for r in entry.relocations
            if not (r.type == RelocationType.BRANCH_24
                    and r.name in LINKER_STUBS)
        ]
        rewritten.append((entry, new_code))
        log.info("Rewrote thunk %s: %d → %d bytes (inlined glue)",
                 entry.name, len(original), len(new_code))
    return rewritten

def _plan_gl_stubs(obj_file: ObjectFile) -> list[GLStubEntry]:
    """Identify imports needing per-import GL stubs (cross-TOC call glue).

    Like the Metrowerks linker's ``findglueroutine`` (called from
    ``checkreferences``), this creates a GL stub for every undefined
    BRANCH_24 target that is not already defined as code/data and is
    not a shared linker stub (``.__ptr_glue``).

    Each stub will get:
      • a 24-byte GL code sequence in the CODE segment
      • a private 4-byte TC entry in the TOC segment
    """
    defined_names: set[str] = set()
    for e in obj_file.code:
        defined_names.add(e.name)
    for e in obj_file.data:
        defined_names.add(e.name)

    # Collect unique BRANCH_24 targets that are undefined
    branch_targets: dict[str, None] = {}   # insertion-ordered set
    for entry in obj_file.code:
        for reloc in entry.relocations:
            if reloc.type == RelocationType.BRANCH_24 and reloc.name not in defined_names:
                branch_targets.setdefault(reloc.name, None)

    stubs: list[GLStubEntry] = []
    for name in branch_targets:
        # .__ptr_glue is a shared linker stub, not a per-import GL stub
        if name in LINKER_STUBS:
            continue
        base = name[1:] if name.startswith(".") else name
        stubs.append(GLStubEntry(
            import_name=name,
            base_name=base,
            tc_name=f"TC_{base}",
        ))
        log.info("Planned GL stub for import %s  (TC entry: TC_%s)", name, base)

    return stubs

def map_segments(file_hdr: FileHeader, obj_hdr: ObjectHeader, obj_file: ObjectFile,
                 li: BinaryIO, needed_stubs: dict[str, bytes],
                 gl_stubs: list[GLStubEntry],
                 rewritten_thunks: dict[str, bytes]):
    """Layout mirrors the Metrowerks PEF linker (``assignaddresses``):

        CODE  – PR → GL → [GL stubs] → [linker stubs] → XO → SV → **TI** → **RO** (+ TT)
        TOC   – TC → [GL TC entries] → TD → TC0   (r2 base = start of this region)
        DATA  – DS → UA → TB → RW → CSTR
        BSS   – BS / UC
    """
    name_to_va: dict[str, int] = {}

    # ── sort code entries by linker slot order (PR before GL) ──────────
    code_entries = sorted(obj_file.code, key=lambda e: _CODE_ENTRY_ORDER.get(e.section_class, 99), ) # -> CODE section (PR, GL, XO, SV)
    code_data_entries: list[DataEntry] = []   # → CODE section (TI, RO, TT)
    toc_entries:       list[DataEntry] = []   # → TOC  (TC, TD, TC0)
    data_entries:      list[DataEntry] = []   # → DATA (DS, UA, TB, RW …)
    bss_entries:       list[DataEntry] = []   # → BSS  (BS, UC)

    for entry in obj_file.data:
        if entry.kind == DataKind.UNINITIALIZED:
            bss_entries.append(entry)
        elif entry.section_class in CODE_DATA_CLASSES:
            code_data_entries.append(entry)
        elif entry.section_class in TOC_CLASSES:
            toc_entries.append(entry)
        else:
            data_entries.append(entry)

    code_data_entries.sort(key=lambda e: _CODE_DATA_ORDER.get(e.section_class, 99))
    toc_entries.sort(key=lambda e: _TOC_ORDER.get(e.section_class, 99))
    data_entries.sort(key=lambda e: _DATA_ORDER.get(e.section_class, 99))

    # Deduplicate imports: skip names that are already defined as code/data
    # entries or linker stubs.  Preserve first-seen order.
    # GL stub import names (e.g. ".Gestalt") are now *defined* by the
    # synthetic GL stubs, so they must not appear in the EXTERN segment.
    defined_names: set[str] = set()
    for e in code_entries:
        defined_names.add(e.name)
    for e in code_data_entries + toc_entries + data_entries + bss_entries:
        defined_names.add(e.name)
    defined_names.update(needed_stubs.keys())
    # Mark GL stub names as defined (they will live in CODE as GL stubs)
    for gs in gl_stubs:
        defined_names.add(gs.import_name)

    unique_imports: list[ImportEntry] = []
    seen_imports: set[str] = set()
    for imp in obj_file.imports:
        if imp.name not in defined_names and imp.name not in seen_imports:
            unique_imports.append(imp)
            seen_imports.add(imp.name)
    # Ensure the base name of every GL stub has an EXTERN slot so the
    # stub's TC entry can reference the import's descriptor / placeholder.
    for gs in gl_stubs:
        if gs.base_name not in defined_names and gs.base_name not in seen_imports:
            unique_imports.append(ImportEntry(name=gs.base_name, section_class="DS"))
            seen_imports.add(gs.base_name)
            log.debug("  added synthetic EXTERN slot for GL base name %s", gs.base_name)

    _EXTERN_SLOT = 4   # 4-byte placeholder per import (32-bit pointer width)
    _GL_STUB_SIZE = len(_GL_STUB_TEMPLATE)   # 24
    _GL_TC_SIZE   = 4                        # one TC entry per GL stub
    gl_stubs_total  = len(gl_stubs) * _GL_STUB_SIZE
    gl_tc_total     = len(gl_stubs) * _GL_TC_SIZE
    stubs_total     = sum(len(b) for b in needed_stubs.values())
    code_total      = sum(e.size for e in code_entries) + gl_stubs_total + stubs_total
    code_data_total = sum(e.size for e in code_data_entries)
    toc_total       = sum(e.size for e in toc_entries) + gl_tc_total
    data_total      = sum(e.size for e in data_entries)
    bss_total       = sum(e.size for e in bss_entries)
    extern_total    = len(unique_imports) * _EXTERN_SLOT

    code_start = CODE_SEG_OFF
    code_end   = code_start + code_total + code_data_total
    toc_start  = code_end
    toc_end    = toc_start + toc_total
    data_start = toc_end
    data_end   = data_start + data_total
    bss_start  = data_end
    bss_end    = bss_start + bss_total
    extern_start = bss_end
    extern_end   = extern_start + extern_total

    if code_end > code_start:
        seg = idaapi.segment_t()
        seg.start_ea = code_start
        seg.end_ea   = code_end
        seg.bitness  = 1
        idaapi.add_segm_ex(seg, "CODE", "CODE", idaapi.ADDSEG_OR_DIE)

    if toc_total > 0:
        seg = idaapi.segment_t()
        seg.start_ea = toc_start
        seg.end_ea   = toc_end
        seg.bitness  = 1
        idaapi.add_segm_ex(seg, "TOC", "DATA", idaapi.ADDSEG_OR_DIE)

    if data_total > 0:
        seg = idaapi.segment_t()
        seg.start_ea = data_start
        seg.end_ea   = data_end
        seg.bitness  = 1
        idaapi.add_segm_ex(seg, "DATA", "DATA", idaapi.ADDSEG_OR_DIE)

    if bss_total > 0:
        seg = idaapi.segment_t()
        seg.start_ea = bss_start
        seg.end_ea   = bss_end
        seg.bitness  = 1
        idaapi.add_segm_ex(seg, "BSS", "BSS", idaapi.ADDSEG_OR_DIE)

    if extern_total > 0:
        seg = idaapi.segment_t()
        seg.start_ea = extern_start
        seg.end_ea   = extern_end
        seg.bitness  = 1
        seg.type     = idaapi.SEG_XTRN
        idaapi.add_segm_ex(seg, "EXTERN", "XTRN", idaapi.ADDSEG_OR_DIE)

    # CODE (PR, GL, [GL stubs], [linker stubs], XO, SV)
    # Split at the GL boundary: per-import GL stubs and shared linker
    # stubs (.__ptr_glue) go right after real GL entries.
    _GL_ORDER = _CODE_ENTRY_ORDER.get("GL", 1)
    pre_stub_entries  = [e for e in code_entries
                         if _CODE_ENTRY_ORDER.get(e.section_class, 99) <= _GL_ORDER]
    post_stub_entries = [e for e in code_entries
                         if _CODE_ENTRY_ORDER.get(e.section_class, 99) > _GL_ORDER]

    cursor = code_start
    for entry in pre_stub_entries: # PR GL
        name_to_va[entry.name] = cursor
        entry.va = cursor
        thunk_bytes = rewritten_thunks.get(entry.name)
        if thunk_bytes is not None:
            for i, b in enumerate(thunk_bytes):
                ida_bytes.patch_byte(cursor + i, b)
        else:
            li.file2base(entry.offsetInFile, cursor, cursor + entry.size, False)
        ida_funcs.add_func(cursor, cursor + entry.size)
        _set_ida_name(cursor, entry.name)
        log.debug("  mapped code %s @ 0x%x  size=0x%x  class=%s",
                  entry.name, cursor, entry.size, entry.section_class)
        cursor += entry.size

    # ── per-import GL stubs (synthetic, from _plan_gl_stubs) ──────────
    for gs in gl_stubs:
        gs.stub_va = cursor
        name_to_va[gs.import_name] = cursor
        for i, b in enumerate(_GL_STUB_TEMPLATE):
            ida_bytes.patch_byte(cursor + i, b)
        ida_funcs.add_func(cursor, cursor + _GL_STUB_SIZE)
        _set_ida_name(cursor, gs.import_name)
        log.info("Synthesized GL stub %s @ 0x%x  (%d bytes)",
                 gs.import_name, cursor, _GL_STUB_SIZE)
        cursor += _GL_STUB_SIZE

    for stub_name, stub_bytes in needed_stubs.items(): # linker stubs (e.g. .__ptr_glue)
        for i, b in enumerate(stub_bytes):
            ida_bytes.patch_byte(cursor + i, b)
        name_to_va[stub_name] = cursor
        ida_funcs.add_func(cursor, cursor + len(stub_bytes))
        _set_ida_name(cursor, stub_name)
        log.info("Synthesized linker stub %s @ 0x%x  (%d bytes)",
                 stub_name, cursor, len(stub_bytes))
        cursor += len(stub_bytes)

    for entry in post_stub_entries: # XO SV
        name_to_va[entry.name] = cursor
        entry.va = cursor
        thunk_bytes = rewritten_thunks.get(entry.name)
        if thunk_bytes is not None:
            for i, b in enumerate(thunk_bytes):
                ida_bytes.patch_byte(cursor + i, b)
        else:
            li.file2base(entry.offsetInFile, cursor, cursor + entry.size, False)
        ida_funcs.add_func(cursor, cursor + entry.size)
        _set_ida_name(cursor, entry.name)
        log.debug("  mapped code %s @ 0x%x  size=0x%x  class=%s",
                  entry.name, cursor, entry.size, entry.section_class)
        cursor += entry.size

    # CODE DATA (TI, RO, TT)
    for entry in code_data_entries:
        name_to_va[entry.name] = cursor
        entry.va = cursor
        if entry.size > 0:
            li.file2base(entry.offsetInFile, cursor, cursor + entry.size, False)
        _set_ida_name(cursor, entry.name)
        parse_data_structure(entry, cursor)
        log.debug("  mapped code-data %s @ 0x%x  size=0x%x  class=%s",
                  entry.name, cursor, entry.size, entry.section_class)
        cursor += entry.size

    # TOC entries (TC, TD, TC0)
    cursor = toc_start
    for entry in toc_entries:
        name_to_va[entry.name] = cursor
        entry.va = cursor
        if entry.size > 0:
            li.file2base(entry.offsetInFile, cursor, cursor + entry.size, False)
        _set_ida_name(cursor, entry.name)
        log.debug("  mapped toc %s @ 0x%x  size=0x%x  class=%s",
                  entry.name, cursor, entry.size, entry.section_class)
        cursor += entry.size

    # Synthetic TC entries for GL stubs (4 bytes each, linker-generated)
    for gs in gl_stubs:
        gs.tc_va = cursor
        name_to_va[gs.tc_name] = cursor
        _set_ida_name(cursor, gs.tc_name)
        log.debug("  mapped gl-tc %s @ 0x%x  (for stub %s)",
                  gs.tc_name, cursor, gs.import_name)
        cursor += _GL_TC_SIZE

    # DATA (DS, UA, TB, RW, CSTR …)
    cursor = data_start
    for entry in data_entries:
        name_to_va[entry.name] = cursor
        entry.va = cursor
        li.file2base(entry.offsetInFile, cursor, cursor + entry.size, False)
        _set_ida_name(cursor, entry.name)
        parse_data_structure(entry, cursor)
        log.debug("  mapped data %s @ 0x%x  size=0x%x  class=%s",
                  entry.name, cursor, entry.size, entry.section_class)
        cursor += entry.size

    # BSS (BS, UC)
    cursor = bss_start
    for entry in bss_entries:
        name_to_va[entry.name] = cursor
        entry.va = cursor
        _set_ida_name(cursor, entry.name)
        log.debug("  mapped bss %s @ 0x%x  size=0x%x", entry.name, cursor, entry.size)
        cursor += entry.size

    # EXTERN (imported symbols — placeholder slots for relocation targets)
    cursor = extern_start
    for imp in unique_imports:
        name_to_va[imp.name] = cursor
        _set_ida_name(cursor, imp.name)
        log.debug("  mapped import %s @ 0x%x  class=%s",
                  imp.name, cursor, imp.section_class)
        cursor += _EXTERN_SLOT

    # ── patch GL stubs now that all VAs are known ─────────────────────
    # Each GL stub's first instruction (lwz r12, 0(r2)) must be patched
    # with the TOC-relative offset of its private TC entry — this is
    # reloc type 0xD in the linker's ``linkmodule``.
    # Each TC entry must be filled with the VA of the import's
    # descriptor (DS) or EXTERN placeholder.
    toc0_va = toc_start
    for gs in gl_stubs:
        # Patch lwz r12, disp(r2)  — d-field is the lower 16 bits
        toc_disp = (gs.tc_va - toc0_va) & 0xFFFF
        insn = 0x81820000 | toc_disp      # lwz r12, disp(r2)
        ida_bytes.patch_dword(gs.stub_va, insn)
        # Fill TC entry with the VA of the base-name import (DS / EXTERN)
        target_va = name_to_va.get(gs.base_name, 0)
        ida_bytes.patch_dword(gs.tc_va, target_va)
        log.info("Patched GL stub %s: lwz r12, 0x%x(r2) → TC @ 0x%x → %s @ 0x%x",
                 gs.import_name, toc_disp, gs.tc_va, gs.base_name, target_va)

    # TOC base (r2)
    log.info("TOC base (r2) = 0x%x  (%d TOC + %d GL-TC entries, %d bytes)",
             toc0_va, len(toc_entries), len(gl_stubs), toc_total)
    _set_toc_base_register(toc0_va)

    return name_to_va, toc0_va

def parse_file(li: BinaryIO):
    file_hdr = _parse_file_header(li)
    log.debug("FileHeader: %s", file_hdr)

    li.seek(file_hdr.obj_offset)
    obj_hdr = _parse_object_header(li)
    log.debug("ObjectHeader: %s", obj_hdr)

    obj_end = file_hdr.obj_offset + obj_hdr.obj_size_with_header
    hunks_start = obj_end - obj_hdr.obj_size

    names = _parse_name_table(li, obj_end)
    log.debug("Name table: %d entries", len(names))
    for name in names:
        log.debug("  %s: %s", name[0].hex(), name[1])

    li.seek(hunks_start)
    parser = HunkParser(li, names)
    obj_file = parser.parse(obj_end)

    return obj_file, file_hdr, obj_hdr

def log_parsed_objects(obj_file: ObjectFile, file_hdr: FileHeader, obj_hdr: ObjectHeader, li: BinaryIO):
    log.info(
        "Parsed: %d code, %d data, %d imports",
        len(obj_file.code), len(obj_file.data), len(obj_file.imports),
    )
    for code_entry in obj_file.code:
        log.debug(
            "Code: %s  offset in file=0x%x  size=0x%x  scope=%s  class=%s (%s)  relocs=%d",
            code_entry.name, code_entry.offsetInFile, code_entry.size,
            code_entry.scope.name, code_entry.section_class,
            _describe_section_class(code_entry.section_class),
            len(code_entry.relocations),
        )
        for reloc in code_entry.relocations:
            log.debug(
                "  Reloc: offset=0x%x  type=%s  class=%s (%s) name=%s",
                reloc.offset, reloc.type.name,
                reloc.section_class, _describe_section_class(reloc.section_class),
                reloc.name,
            )

    for data_entry in obj_file.data:
        log.debug(
            "Data: %s  offset in file=0x%x  size=0x%x  scope=%s  class=%s (%s)  relocs=%d",
            data_entry.name, data_entry.offsetInFile, data_entry.size,
            data_entry.scope.name, data_entry.section_class,
            _describe_section_class(data_entry.section_class),
            len(data_entry.relocations),
        )
        for reloc in data_entry.relocations:
            log.debug(
                "  Reloc: offset=0x%x  type=%s  class=%s (%s) name=%s",
                reloc.offset, reloc.type.name,
                data_entry.section_class, _describe_section_class(data_entry.section_class),
                reloc.name,
            )

    for imp in obj_file.imports:
        log.debug(
            "Import: %s  class=%s (%s)",
            imp.name, imp.section_class,
            _describe_section_class(imp.section_class),
        )

def _set_toc_base_register(toc0_va: int) -> None:
    """Tell IDA's PPC processor module that r2 (rtoc) = *toc0_va*."""
    try:
        reg = ida_idp.str2reg("rtoc")
        if reg < 0:
            reg = ida_idp.str2reg("r2")
        if reg < 0:
            log.warning("Cannot find rtoc/r2 register id — TOC hints unavailable")
            return
        seg = idaapi.get_first_seg()
        while seg:
            ida_segregs.set_default_sreg_value(seg, reg, toc0_va)
            seg = idaapi.get_next_seg(seg.start_ea)
        log.info("Set rtoc = 0x%x for all segments", toc0_va)
    except Exception as exc:
        log.warning("Failed to set TOC register: %s", exc)

def _ha16(offset: int) -> int:
    offset &= 0xFFFFFFFF
    lo = offset & 0xFFFF
    hi = (offset >> 16) & 0xFFFF
    if lo >= 0x8000:
        hi = (hi + 1) & 0xFFFF
    return hi

def _lo16(offset: int) -> int:
    return offset & 0xFFFF

def _collect_needed_stubs(obj_file: ObjectFile) -> dict[str, bytes]:
    """Return linker stubs referenced by relocations but not defined in the object file.

    The Metrowerks linker emits these routines (e.g. ``.__ptr_glue``) into
    the final executable right after the GL section, but they are never
    present in individual ``.o`` files.
    """
    defined: set[str] = set()
    for e in obj_file.code:
        defined.add(e.name)
    for e in obj_file.data:
        defined.add(e.name)

    needed: dict[str, bytes] = {}
    for entry in obj_file.code:
        for reloc in entry.relocations:
            if reloc.name not in defined and reloc.name in LINKER_STUBS:
                needed[reloc.name] = LINKER_STUBS[reloc.name]
    for entry in obj_file.data:
        for reloc in entry.relocations:
            if reloc.name not in defined and reloc.name in LINKER_STUBS:
                needed[reloc.name] = LINKER_STUBS[reloc.name]
    return needed


def apply_relocations(obj_file: ObjectFile, objects_dict: dict[str, int], toc0_va: int) -> None:
    for code_entry in obj_file.code:
        for reloc in code_entry.relocations:
            try:
                target_ea = objects_dict.get(reloc.name)
                if target_ea is None:
                    log.warning("Unknown relocation target: %s", reloc.name)
                    continue
                reloc_ea = code_entry.va + reloc.offset
                apply_relocation(reloc_ea, target_ea, reloc.type, toc0_va)
            except Exception as e:
                log.error("Failed to apply relocation: %s", e)
    for data_entry in obj_file.data:
        for reloc in data_entry.relocations:
            try:
                target_ea = objects_dict.get(reloc.name)
                if target_ea is None:
                    log.warning("Unknown relocation target: %s", reloc.name)
                    continue
                reloc_ea = data_entry.va + reloc.offset
                apply_relocation(reloc_ea, target_ea, reloc.type, toc0_va)
            except Exception as e:
                log.error("Failed to apply relocation: %s", e)

def apply_relocation(reloc_ea: int, target_ea: int,
                     reloc_type: RelocationType, toc0_va: int) -> None:
    if reloc_type == RelocationType.BRANCH_24:
        # PPC branch instruction (b / bl):
        #   bits  0-5  : opcode
        #   bits  6-29 : LI  (signed 24-bit *word* offset, stored <<2)
        #   bit  30    : AA (absolute)
        #   bit  31    : LK (link)
        insn = ida_bytes.get_dword(reloc_ea)
        existing_li = insn & 0x03FFFFFC
        new_offset  = existing_li + target_ea - reloc_ea
        patched     = (insn & 0xFC000003) | (new_offset & 0x03FFFFFC)
        ida_bytes.patch_dword(reloc_ea, patched)
        log.debug("BRANCH_24  ea=0x%x  target=0x%x  disp=%d  0x%08x→0x%08x",
                  reloc_ea, target_ea, new_offset, insn, patched)

    elif reloc_type == RelocationType.ABS_32:
        # R_POS — 32-bit absolute.
        existing = ida_bytes.get_dword(reloc_ea)
        patched  = (existing + target_ea) & 0xFFFFFFFF
        ida_bytes.patch_dword(reloc_ea, patched)
        log.debug("ABS_32  ea=0x%x  target=0x%x  0x%08x→0x%08x",
                  reloc_ea, target_ea, existing, patched)

    elif reloc_type == RelocationType.RL_32:
        # R_RL — 32-bit relocatable-load (code pointer in DS descriptor).
        # Linker (case 0x10): *v6 += target_addr
        existing = ida_bytes.get_dword(reloc_ea)
        patched  = (existing + target_ea) & 0xFFFFFFFF
        ida_bytes.patch_dword(reloc_ea, patched)
        log.debug("RL_32  ea=0x%x  target=0x%x  0x%08x→0x%08x",
                  reloc_ea, target_ea, existing, patched)

    elif reloc_type in (RelocationType.TOC_D16, RelocationType.TOC_D16_IL):
        # R_TOC / R_GL — 16-bit TOC-relative displacement in the
        # d-field (bits 16-31) of a D-form instruction such as
        #   lwz  rD, offset(r2)
        insn       = ida_bytes.get_dword(reloc_ea)
        existing_d = insn & 0xFFFF
        toc_disp   = (existing_d + target_ea - toc0_va) & 0xFFFF
        patched    = (insn & 0xFFFF0000) | toc_disp
        ida_bytes.patch_dword(reloc_ea, patched)
        log.debug("TOC_D16  ea=0x%x  target=0x%x  toc_off=%d  0x%08x→0x%08x",
                  reloc_ea, target_ea, target_ea - toc0_va, insn, patched)

    elif reloc_type in (RelocationType.HA_16, RelocationType.HA_16_IL):
        # R_HA — High-adjusted 16-bit, TOC-relative.
        # Used as the first half of an addis/addi or addis/lwz pair:
        #   addis rX, r2, ha16(target − toc0)
        insn       = ida_bytes.get_dword(reloc_ea)
        toc_offset = target_ea - toc0_va
        ha         = _ha16(toc_offset)
        patched    = (insn & 0xFFFF0000) | ha
        ida_bytes.patch_dword(reloc_ea, patched)
        log.debug("HA_16  ea=0x%x  target=0x%x  toc_off=0x%x  ha=0x%04x  0x%08x→0x%08x",
                  reloc_ea, target_ea, toc_offset & 0xFFFFFFFF, ha, insn, patched)

    elif reloc_type in (RelocationType.LO_16, RelocationType.LO_16_IL):
        # R_LO — Low 16-bit, TOC-relative.
        # Second half of the addis/addi or addis/lwz pair:
        #   lwz rY, lo16(target − toc0)(rX)
        insn       = ida_bytes.get_dword(reloc_ea)
        toc_offset = target_ea - toc0_va
        lo         = _lo16(toc_offset)
        patched    = (insn & 0xFFFF0000) | lo
        ida_bytes.patch_dword(reloc_ea, patched)
        log.debug("LO_16  ea=0x%x  target=0x%x  toc_off=0x%x  lo=0x%04x  0x%08x→0x%08x",
                  reloc_ea, target_ea, toc_offset & 0xFFFFFFFF, lo, insn, patched)

    elif reloc_type == RelocationType.REL_16:
        # R_REL — 16-bit PC-relative signed displacement.
        insn       = ida_bytes.get_dword(reloc_ea)
        existing_d = insn & 0xFFFF
        pc_disp    = (existing_d + target_ea - reloc_ea) & 0xFFFF
        patched    = (insn & 0xFFFF0000) | pc_disp
        ida_bytes.patch_dword(reloc_ea, patched)
        log.debug("REL_16  ea=0x%x  target=0x%x  disp=%d  0x%08x→0x%08x",
                  reloc_ea, target_ea, target_ea - reloc_ea, insn, patched)

    else:
        log.warning("Unhandled relocation type %s at ea=0x%x  target=0x%x",
                    reloc_type.name, reloc_ea, target_ea)

def accept_file(li, filename: str):
    li.seek(0)
    magic = li.read(len(MWOBPPC_MAGIC))
    if magic == MWOBPPC_MAGIC:
        return MWOBPPC_FORMAT_NAME
    return 0

def load_file(li, neflags, format: str) -> int:
    try:
        return _load_file_impl(li, neflags, format)
    except Exception:
        log.exception("load_file failed")
        return 0

def _load_file_impl(li, neflags, format: str) -> int:
    li.seek(0)
    idaapi.set_processor_type("PPC", ida_idp.SETPROC_LOADER_NON_FATAL)
    # Clear LFLG_64BIT to force the database into 32-bit mode (decompiler issue).
    ida_ida.inf_set_lflags(ida_ida.inf_get_lflags() & ~ida_ida.LFLG_64BIT)

    log.debug("Section class reference:")
    for abbr, desc in SECTION_CLASS_DESCRIPTIONS.items():
        log.debug("  %-4s  %s", abbr, desc)

    obj_file, file_hdr, obj_hdr = parse_file(li)
    log_parsed_objects(obj_file, file_hdr, obj_hdr, li)

    # ── linker-style post-processing ──────────────────────────────────
    # 1. Rewrite compiler thunks (@xxx) to inline the glue code,
    #    mirroring ``rewritethunkintoglueroutine`` in the linker.
    thunk_rewrites = _rewrite_thunks(obj_file, li)
    rewritten_thunks: dict[str, bytes] = {
        entry.name: new_bytes for entry, new_bytes in thunk_rewrites
    }

    # 2. Plan per-import GL stubs for remaining undefined BRANCH_24
    #    targets, mirroring ``findglueroutine`` / ``checkreferences``.
    gl_stubs = _plan_gl_stubs(obj_file)

    # 3. Collect shared linker stubs (.__ptr_glue) still needed after
    #    thunk rewriting removed some references.
    needed_stubs = _collect_needed_stubs(obj_file)

    objects_dict, toc0_va = map_segments(
        file_hdr, obj_hdr, obj_file, li,
        needed_stubs, gl_stubs, rewritten_thunks,
    )
    apply_relocations(obj_file, objects_dict, toc0_va)

    return 1
