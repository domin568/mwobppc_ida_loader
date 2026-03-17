import struct
import sys
from dataclasses import dataclass, field
from enum import Enum

class CodeType(Enum):
	LOCAL = 0
	GLOBAL = 1

class RelocType(Enum):
	BIT_16 = 0
	BIT_16_IL = 1
	BIT_24 = 2
	BIT_32 = 3
	BIT_32_RL = 4
	BIT_16_REL = 5
	BIT_16_HA = 6
	BIT_16_LO = 7
	BIT_16_HA_IL = 8
	BIT_16_LO_IL = 9

class DataType(Enum):
	LOCAL_UDATA = 0
	GLOBAL_UDATA = 1
	LOCAL_IDATA = 2
	GLOBAL_IDATA = 3

@dataclass
class CodeInfo:
	name : str
	offset: int
	size: int
	type: CodeType
	classType: str

@dataclass
class DataInfo:
	name: str
	offset: int
	size: int
	type: DataType
	classType: str

@dataclass
class RelocationInfo:
	name : str
	offset: int
	type: RelocType
	classType: str

@dataclass
class ObjectFile:
	code : list[CodeInfo] = field(default_factory=list)
	data: list[DataInfo] = field(default_factory=list)
	relocations: list[RelocationInfo] = field(default_factory=list)

def get_names(li, offset):
	li.seek(offset)
	names = []
	while 1:
		hdr = li.read(2)
		if (len(hdr) < 2):
			break
		name_bytes = bytearray()
		while(1):
			char = li.read(1)
			if char == b"\x00":
				break
			name_bytes += char
		names.append([hdr, name_bytes.decode(errors="ignore")])
	return names

def read_struct(fmt, li):
	size = struct.calcsize(fmt)
	data = li.read(size)
	return struct.unpack(fmt, data)

def dump_xref(li, names, data, reloc_type):
	(
		classIdx,
		unk,
		nameIdx,
		off,
	) = read_struct(">BBII", li)
	print("Offset={} Class={} Name={}".format(off, classType[classIdx], names[nameIdx - 1][1]))

	data.relocations.append(RelocationInfo(
							  name=names[nameIdx - 1][1],
							  offset=off,
							  type=reloc_type,
							  classType=classType[classIdx]))

def dump_data(li, names, data, data_type):
	(
		classIdx,
		align,
		nameIdx,
		dataSize,
		unk2,
		unk3,
	) = read_struct(">BBIIII", li)

	data.data.append(DataInfo(
							  name=names[nameIdx - 1][1],
							  offset=li.tell(),
							  size=dataSize,
							  type=data_type,
							  classType=classType[classIdx]))
	data = li.read(dataSize)
	padding = (-dataSize) & 3
	if padding:
		li.read(padding)
	print("Align={} Class={} Name={} Size={}".format(align, classType[classIdx], names[nameIdx - 1][1], dataSize))

def dump_udata(li, names, data, data_type):
	(
		classIdx,
		align,
		nameIdx,
		dataSize,
		unk2,
		unk3,
	) = read_struct(">BBIIII", li)

	data.data.append(DataInfo(name=names[nameIdx - 1][1],
							  offset=0,
							  size=dataSize,
							  type=data_type,
							  classType=classType[classIdx]))
	print("Align={} Class={} Name={}, Size={}".format(align, classType[classIdx], names[nameIdx - 1][1], dataSize))

def dump_code(li, names, data, code_type):
	(
		classIdx,
		align,
		nameIdx,
		codeSize,
		unk1,
		unk2,
	) = read_struct(">BBIIII", li)

	data.code.append(
		CodeInfo(
			         name=names[nameIdx - 1][1],
					 offset=li.tell(),
					 size=codeSize,
					 type=code_type,
					 classType=classType[classIdx]))
	li.read(codeSize)
	padding = (-codeSize) & 3
	if padding:
		li.read(padding)
	print("Align={} Class={} Name={}, Size={}".format(align, classType[classIdx], names[nameIdx - 1][1], codeSize))

def dump_hunk_start(li, names, data):
	li.read(2)

def dump_hunk_end(li, names, data):
	li.read(2)

def dump_hunk_segment(li, names, data):
	pass

def dump_hunk_local_code(li, names, data):
	dump_code(li, names, data, CodeType.LOCAL)

def dump_hunk_global_code(li, names, data):
	dump_code(li, names, data, CodeType.GLOBAL)

def dump_hunk_local_udata(li, names, data):
	dump_udata(li, names, data, DataType.LOCAL_UDATA)

def dump_hunk_global_udata(li, names, data):
	dump_udata(li, names, data, DataType.GLOBAL_UDATA)

def dump_hunk_local_idata(li, names, data):
	dump_data(li, names, data, DataType.LOCAL_IDATA)

def dump_hunk_global_idata(li, names, data):
	dump_data(li, names, data, DataType.GLOBAL_IDATA)

def dump_hunk_global_entry(li, names, data):
	pass

def dump_hunk_local_entry(li, names, data):
	pass

def dump_hunk_import(li, names, data):
	pass

def dump_hunk_xref_16bit(li, names, data):
	dump_xref(li, names, data, RelocType.BIT_16)

def dump_hunk_xref_16bit_il(li, names, data):
	dump_xref(li, names, data, RelocType.BIT_16_IL)

def dump_hunk_xref_24bit(li, names, data):
	dump_xref(li, names, data, RelocType.BIT_24)

def dump_hunk_xref_32bit(li, names, data):
	dump_xref(li, names, data, RelocType.BIT_32)

def dump_hunk_xref_32bit_rl(li, names, data):
	dump_xref(li, names, data, RelocType.BIT_32_RL)

def dump_hunk_deinit_code(li, names, data):
	pass

def dump_hunk_library_break(li, names, data):
	pass

def dump_hunk_import_container(li, names, data):
	pass

def dump_hunk_source_break(li, names, data):
	pass

def dump_hunk_xref_16bit_rel(li, names, data):
	dump_xref(li, names, data, RelocType.BIT_16_REL)

def dump_hunk_method_ref(li, names, data):
	pass

def dump_hunk_class_def(li, names, data):
	pass

def dump_hunk_force_active(li, names, data):
	pass

def dump_hunk_xref_ha_16bit(li, names, data):
	dump_xref(li, names, data, RelocType.BIT_16_HA)

def dump_hunk_xref_lo_16bit(li, names, data):
	dump_xref(li, names, data, RelocType.BIT_16_LO)

def dump_hunk_xref_ha_16bit_il(li, names, data):
	dump_xref(li, names, data, RelocType.BIT_16_HA_IL)

def dump_hunk_xref_lo_16bit_il(li, names, data):
	dump_xref(li, names, data, RelocType.BIT_16_LO_IL)

Hunk_Names = [
   "HUNK_START",            #Eg
   "HUNK_END",              #Eh
   "HUNK_SEGMENT",          #Ei
   "HUNK_LOCAL_CODE",       #Ej
   "HUNK_GLOBAL_CODE",      #Ek
   "HUNK_LOCAL_UDATA",      #El
   "HUNK_GLOBAL_UDATA",     #Em
   "HUNK_LOCAL_IDATA",      #En
   "HUNK_GLOBAL_IDATA",     #Eo
   "HUNK_GLOBAL_ENTRY",     #Ep
   "HUNK_LOCAL_ENTRY",      #Eq
   "HUNK_IMPORT",           #Er
   "HUNK_XREF_16BIT",       #Es
   "HUNK_XREF_16BIT_IL",    #Et
   "HUNK_XREF_24BIT",       #Eu
   "HUNK_XREF_32BIT",       #Ev
   "HUNK_XREF_32BIT_RL",    #Ew
   "HUNK_DEINIT_CODE",      #Ex
   "HUNK_LIBRARY_BREAK",    #Ey
   "HUNK_IMPORT_CONTAINER", #Ez
   "HUNK_SOURCE_BREAK",     #E{
   "HUNK_XREF_16BIT_REL",   #E|
   "HUNK_METHOD_REF",       #E}
   "HUNK_CLASS_DEF",        #E~
   "HUNK_FORCE_ACTIVE",     #E\x7f
   "HUNK_XREF_HA_16BIT",    #E\x80
   "HUNK_XREF_LO_16BIT",    #E\x81
   "HUNK_XREF_HA_16BIT_IL", #E\x82
   "HUNK_XREF_LO_16BIT_IL", #E\x83
]

Opcode_Impl_Array = [
	dump_hunk_start,
	dump_hunk_end,
	dump_hunk_segment,
	dump_hunk_local_code,
	dump_hunk_global_code,
	dump_hunk_local_udata,
	dump_hunk_global_udata,
	dump_hunk_local_idata,
	dump_hunk_global_idata,
	dump_hunk_global_entry,
	dump_hunk_local_entry,
	dump_hunk_import,
	dump_hunk_xref_16bit,
	dump_hunk_xref_16bit_il,
	dump_hunk_xref_24bit,
	dump_hunk_xref_32bit,
	dump_hunk_xref_32bit_rl,
	dump_hunk_deinit_code,
	dump_hunk_library_break,
	dump_hunk_import_container,
	dump_hunk_source_break,
	dump_hunk_xref_16bit_rel,
	dump_hunk_method_ref,
	dump_hunk_class_def,
	dump_hunk_force_active,
	dump_hunk_xref_ha_16bit,
	dump_hunk_xref_lo_16bit,
	dump_hunk_xref_ha_16bit_il,
	dump_hunk_xref_lo_16bit_il,
]

classType = [
	'PR',
	'RO',
	'DB',
	'TC',
	'UA',
	'RW',
	'GL',
	'XO',
	'SV',
	'BS',
	'DS',
	'UC',
	'TI',
	'TB',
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
]

def accept_file(li, filename):
    li.seek(0)
    magic = li.read(7)

    if magic == b"MWOBPPC":
        return  {
        	format:"Metrowerks PPC Object",
        	"processor": "powerpc"
        }
    return 0

def load_file(li):
	li.seek(0)

	(
		magic,
		version,
		flags,
		codeSize,
		dataSize,
		unkContainer
	) = read_struct(">8sIIIII", li)

	(
		unk2,
		headerSize,
		filePathOffset,
		objOffset,
		objFileSize
	) = read_struct(">IIIII", li)

	li.seek(objOffset)

	(
		magicObjHeader,
		unk3,
		objSize,
		objSizeWithHeader,
		symbolCount,
		unk6,
		unk7,
		objCodeSize,
		objUDataSize,
		objIDataSize,
		objTocSize
	) = read_struct(">4sIIIIIIIIII", li)

	objEndOffset = objOffset + objSizeWithHeader
	pos = objOffset + objSizeWithHeader - objSize
	names = get_names(li, objEndOffset)
	li.seek(pos)

	data = ObjectFile()

	while (li.tell() < objEndOffset):
		opcode = li.read(2)
		#print("op:{} offset:{}".format(opcode, hex(li.tell() - 2)))
		idx = opcode[1] - ord('g')
		print(Hunk_Names[idx])
		Opcode_Impl_Array[idx](li, names, data)
	print(data)
	return 1

def main():
	f = open(sys.argv[1], "rb")
	load_file(f)

if __name__ == "__main__":
	main()