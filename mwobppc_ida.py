#IDA Pro loader plugin for Metrowerks PowerPC (MWOBPPC) object files.

import logging
import struct
from dataclasses import dataclass, field
from enum import Enum, IntEnum
from typing import BinaryIO, Callable

import idaapi
import ida_funcs
import ida_idp
import ida_kernwin
import ida_name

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
_OPCODE_BASE = ord("g")

#guessed explanations

SECTION_CLASSES: tuple[str, ...] = (
    "PR",   
    "RO",   
    "DB",   
    "TC",   
    "UA",   
    "RW",   
    "GL",   
    "XO",   
    "SV",   
    "BS",   
    "DS",   
    "UC",   
    "TI",   
    "TB",   
    "???",  
    "TC0",  
    "TD",   
    "NL",   
    "LZ",   
    "ST",   
    "PST",  
    "XC",   
    "TT",   
    "TX",   
    "CSTR", 
)

SECTION_CLASS_DESCRIPTIONS: dict[str, str] = {
    "PR":   "Procedure",
    "RO":   "Read-Only",
    "DB":   "Debug",
    "TC":   "TOC Entry", # 4-byte r2-relative TOC slot for code references (lwz rX, sym@toc(r2))
    "UA":   "Unclassified", #absolute-addressed data
    "RW":   "Read-Write",
    "GL":   "Global Linkage",
    "XO":   "Extended Offset",
    "SV":   "Supervisor", # privileged code
    "BS":   "BSS",
    "DS":   "Descriptors", # data words containing code pointers for DS-form instructions (e.g. function pointers in vtables)
    "UC":   "Unnamed Common",
    "TI":   "Exception Index",
    "TB":   "Exception Table",
    "???":  "Unknown/reserved",
    "TC0":  "TOC0 Anchor", # TOC-base anchor (r2 value)
    "TD":   "TOC Data", # TOC-addressed data
    "NL":   "No-Load", #non-loadable section
    "LZ":   "Lazy", # lazily-bound imports
    "ST":   "String Table",
    "PST":  "Pascal Strings",
    "XC":   "Exception Ctrl",
    "TT":   "Traceback Table",
    "TX":   "Extended TB",
    "CSTR": "C String",
}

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

@dataclass(frozen=True)
class CodeEntry:
    name: str
    offset: int
    size: int
    scope: SymbolScope
    section_class: str


@dataclass(frozen=True)
class DataEntry:
    name: str
    offset: int
    size: int
    scope: SymbolScope
    kind: DataKind
    section_class: str


@dataclass(frozen=True)
class RelocationEntry:
    name: str
    offset: int
    type: RelocationType
    section_class: str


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
    relocations: list[RelocationEntry] = field(default_factory=list)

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
            offset=self._stream.tell(),
            size=code_size,
            scope=scope,
            section_class=section_class,
        ))

        self._stream.read(code_size)
        _skip_alignment(self._stream, code_size)

        log.debug("CODE  align=%d class=%s (%s) name=%s size=0x%x",
                  align, section_class, _describe_section_class(section_class), name, code_size)

    def _parse_initialized_data(self, scope: SymbolScope) -> None:
        class_idx, align, name_idx, data_size, _unk2, _unk3 = (
            _read_struct(">BBIIII", self._stream)
        )
        section_class = _resolve_section_class(class_idx)
        name = self._resolve_name(name_idx)

        self._result.data.append(DataEntry(
            name=name,
            offset=self._stream.tell(),
            size=data_size,
            scope=scope,
            kind=DataKind.INITIALIZED,
            section_class=section_class,
        ))

        self._stream.read(data_size)         # skip past actual data bytes
        _skip_alignment(self._stream, data_size)

        log.debug("IDATA align=%d class=%s (%s) name=%s size=0x%x",
                  align, section_class, _describe_section_class(section_class), name, data_size)

    def _parse_uninitialized_data(self, scope: SymbolScope) -> None:
        class_idx, align, name_idx, data_size, _unk2, _unk3 = (
            _read_struct(">BBIIII", self._stream)
        )
        section_class = _resolve_section_class(class_idx)
        name = self._resolve_name(name_idx)

        self._result.data.append(DataEntry(
            name=name,
            offset=0,
            size=data_size,
            scope=scope,
            kind=DataKind.UNINITIALIZED,
            section_class=section_class,
        ))

        log.debug("UDATA align=%d class=%s (%s) name=%s size=0x%x",
                  align, section_class, _describe_section_class(section_class), name, data_size)

    def _parse_xref(self, reloc_type: RelocationType) -> None:
        class_idx, _unk, name_idx, offset = (
            _read_struct(">BBII", self._stream)
        )
        section_class = _resolve_section_class(class_idx)
        name = self._resolve_name(name_idx)

        self._result.relocations.append(RelocationEntry(
            name=name,
            offset=offset,
            type=reloc_type,
            section_class=section_class,
        ))

        log.debug("XREF  offset=0x%x class=%s (%s) name=%s type=%s",
                  offset, section_class, _describe_section_class(section_class), name, reloc_type.name)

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
            HunkType.IMPORT:           lambda: self._skip(6),
            HunkType.LIBRARY_BREAK:    lambda: self._skip(2),
            HunkType.IMPORT_CONTAINER: lambda: self._skip(18),
            HunkType.SOURCE_BREAK:     lambda: self._skip(10),
            HunkType.DEINIT_CODE:      noop,
            HunkType.METHOD_REF:       noop,
            HunkType.CLASS_DEF:        noop,
            HunkType.FORCE_ACTIVE:     noop,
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

    log.debug("Section class reference:")
    for abbr, desc in SECTION_CLASS_DESCRIPTIONS.items():
        log.debug("  %-4s  %s", abbr, desc)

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

    log.info(
        "Parsed: %d code, %d data, %d reloc entries",
        len(obj_file.code), len(obj_file.data), len(obj_file.relocations),
    )

    segm = idaapi.segment_t()
    segm.start_ea = 0
    segm.end_ea = file_hdr.code_size
    idaapi.add_segm_ex(segm, "CODE", "CODE", idaapi.ADDSEG_OR_DIE)

    cursor = 0
    for entry in obj_file.code:
        li.file2base(entry.offset, cursor, cursor + entry.size, False)
        ida_funcs.add_func(cursor, cursor + entry.size)
        _set_ida_name(cursor, entry.name)
        log.debug("  mapped %s @ 0x%x  size=0x%x", entry.name, cursor, entry.size)
        cursor += entry.size

    return 1
