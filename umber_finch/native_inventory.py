"""Read-only bounded PE, ELF and Mach-O structural inventory.

No program execution, imports resolved, disassembly, process access, or calls
to platform APIs. Only structural region fingerprints and broad static
capability categories; raw section names, paths and bytes are never emitted.
"""
from __future__ import annotations
import hashlib
import struct
from .scanner import Audit,safe_open
from .taxonomy import static_candidates

MAX_NATIVE=64*1024**2
MAX_REGIONS=4096
MAX_COMMANDS=8192
MAX_SLICES=32
MAX_HASHED=128*1024**2


class View:
    def __init__(self,data):
        self.data=data
    def get(self,off,size):
        if type(off) is not int or type(size) is not int or off<0 or size<0 or off>len(self.data) or size>len(self.data)-off:
            raise ValueError("region outside artifact")
        return self.data[off:off+size]
    def unpack(self,fmt,off):
        return struct.unpack(fmt,self.get(off,struct.calcsize(fmt)))


def region(view,offset,size,kind,flags):
    view.get(offset,size)
    return (offset,size,kind,flags)


def pe(view):
    if len(view.data)<64:
        raise ValueError("truncated DOS header")
    offset=view.unpack("<I",0x3c)[0]
    if offset<64 or view.get(offset,4)!=b"PE\0\0":
        raise ValueError("invalid PE signature")
    machine,count,_,_,_,opt_size,characteristics=view.unpack("<HHIIIHH",offset+4)
    if count>MAX_REGIONS or opt_size<2:
        raise ValueError("PE header budget")
    opt=offset+24
    view.get(opt,opt_size)
    magic=view.unpack("<H",opt)[0]
    if magic not in (0x10b,0x20b) or opt_size<(96 if magic==0x10b else 112):
        raise ValueError("unsupported optional header")
    table=opt+opt_size
    view.get(table,count*40)
    regions=[]
    for i in range(count):
        off=table+i*40
        size,raw=view.unpack("<II",off+16)
        flags=view.unpack("<I",off+36)[0]
        if size:
            regions.append(region(view,raw,size,"section",
                                  {"readable":bool(flags&0x40000000),"writable":bool(flags&0x80000000),"executable":bool(flags&0x20000000)}))
    return {"format":"pe","bits":32 if magic==0x10b else 64,"machine":machine,"byte_order":"little"},regions,[]


def elf(view):
    ident=view.get(0,16)
    if ident[4] not in (1,2) or ident[5] not in (1,2) or ident[6]!=1:
        raise ValueError("unsupported ELF identification")
    bits=32 if ident[4]==1 else 64
    endian="<" if ident[5]==1 else ">"
    fmt=endian+("HHIIIIIHHHHHH" if bits==32 else "HHIQQQIHHHHHH")
    fields=view.unpack(fmt,16)
    _,machine,ver,_,phoff,shoff,_,ehsize,phentsize,phnum,shentsize,shnum,shstr=fields
    if ver!=1 or ehsize!=(52 if bits==32 else 64):
        raise ValueError("ELF header version")
    regions=[]
    gaps=[]
    # Extended counts are not silently interpreted as absent sections.
    if phnum==0xffff or (shnum==0 and shoff!=0) or shstr==0xffff:
        return {"format":"elf","bits":bits,"machine":machine,"byte_order":"little" if endian=="<" else "big"},[],["extended_numbering_unsupported"]
    if phnum>MAX_REGIONS or shnum>MAX_REGIONS:
        raise ValueError("ELF table budget")
    if shnum:
        minimum=40 if bits==32 else 64
        if not shoff or shentsize<minimum:
            raise ValueError("invalid section table")
        view.get(shoff,shentsize*shnum)
        for i in range(shnum):
            off=shoff+i*shentsize
            vals=view.unpack(endian+("IIIIIIIIII" if bits==32 else "IIQQQQIIQQ"),off)
            _,typ,flags,_,data_off,size,*_=vals
            if size and typ not in (0,8): # NOBITS has no file bytes.
                regions.append(region(view,data_off,size,"section",{"allocated":bool(flags&2),"writable":bool(flags&1),"executable":bool(flags&4)}))
    elif phnum:
        minimum=32 if bits==32 else 56
        if not phoff or phentsize<minimum:
            raise ValueError("invalid program table")
        view.get(phoff,phentsize*phnum)
        for i in range(phnum):
            off=phoff+i*phentsize
            vals=view.unpack(endian+("IIIIIIII" if bits==32 else "IIQQQQQQ"),off)
            if bits==32:
                typ,data_off,_,_,size,_,flags,_=vals
            else:
                typ,flags,data_off,_,_,size,_,_=vals
            if size and typ==1:
                regions.append(region(view,data_off,size,"load_segment",{"readable":bool(flags&4),"writable":bool(flags&2),"executable":bool(flags&1)}))
        gaps.append("section_table_unavailable")
    else:
        gaps.append("no_file_regions")
    return {"format":"elf","bits":bits,"machine":machine,"byte_order":"little" if endian=="<" else "big"},regions,gaps


MACH_MAGIC={b"\xce\xfa\xed\xfe":("<",32),b"\xcf\xfa\xed\xfe":("<",64),
            b"\xfe\xed\xfa\xce":(">",32),b"\xfe\xed\xfa\xcf":(">",64)}
FAT_MAGIC={b"\xca\xfe\xba\xbe":(">",32),b"\xbe\xba\xfe\xca":("<",32),
           b"\xca\xfe\xba\xbf":(">",64),b"\xbf\xba\xfe\xca":("<",64)}


def macho(view):
    endian,bits=MACH_MAGIC[view.get(0,4)]
    header=32 if bits==64 else 28
    _,machine,_,_,count,cmd_bytes,flags=view.unpack(endian+"IIIIIII",0)
    view.get(0,header)
    if count>MAX_COMMANDS:
        raise ValueError("load command budget")
    view.get(header,cmd_bytes)
    off=header
    end=header+cmd_bytes
    regions=[]
    for _ in range(count):
        if end-off<8:
            raise ValueError("truncated load command")
        command,size=view.unpack(endian+"II",off)
        if size<8 or size>end-off or size%4:
            raise ValueError("load command bounds")
        if command in (1,0x19):
            expected=56 if command==1 else 72
            if size<expected or (command==1)!=(bits==32):
                raise ValueError("invalid segment command")
            if command==1:
                _,_,_,_,_,fileoff,filesize,maxprot,initprot,nsects,_=view.unpack(endian+"II16sIIIIIIII",off)
                sect_size=68
            else:
                _,_,_,_,_,fileoff,filesize,maxprot,initprot,nsects,_=view.unpack(endian+"II16sQQQQIIII",off)
                sect_size=80
            if nsects>MAX_REGIONS or expected+nsects*sect_size>size:
                raise ValueError("segment section table bounds")
            if filesize:
                regions.append(region(view,fileoff,filesize,"segment",{"readable":bool(initprot&1),"writable":bool(initprot&2),"executable":bool(initprot&4)}))
                if len(regions)>MAX_REGIONS:
                    raise ValueError("segment budget")
        off+=size
    if off!=end:
        raise ValueError("load command count mismatch")
    return {"format":"macho","bits":bits,"machine":machine,"byte_order":"little" if endian=="<" else "big"},regions,[]


def thin(data):
    view=View(data)
    magic=view.get(0,4)
    if magic[:2]==b"MZ":
        meta,regions,gaps=pe(view)
    elif magic==b"\x7fELF":
        meta,regions,gaps=elf(view)
    elif magic in MACH_MAGIC:
        meta,regions,gaps=macho(view)
    else:
        raise ValueError("unsupported executable format")
    rows=[]
    hashed=0
    for i,(off,size,kind,flags) in enumerate(regions):
        hashed+=size
        if hashed>min(MAX_HASHED,2*len(data)):
            gaps.append("region_hash_budget")
            break
        content=view.get(off,size)
        rows.append({"region":i,"kind":kind,"bytes":size,"sha256":hashlib.sha256(content).hexdigest(),
                     "flags":flags,"category_candidates":sorted(static_candidates(content))})
    return {**meta,"sha256":hashlib.sha256(data).hexdigest(),"bytes":len(data),
            "regions":rows,"category_candidates":sorted(static_candidates(data)),
            "coverage":"partial" if gaps else "supported_structure_only","gaps":sorted(set(gaps))}


def inspect(data):
    if not isinstance(data,bytes) or not 4<=len(data)<=MAX_NATIVE:
        raise ValueError("native input size")
    magic=data[:4]
    if magic not in FAT_MAGIC:
        result=thin(data)
    else:
        view=View(data)
        endian,bits=FAT_MAGIC[magic]
        count=view.unpack(endian+"I",4)[0]
        if not 1<=count<=MAX_SLICES:
            raise ValueError("fat slice budget")
        fmt=endian+("IIIII" if bits==32 else "IIQQII")
        size=struct.calcsize(fmt)
        header=8+size*count
        view.get(0,header)
        intervals=[]
        slices=[]
        for i in range(count):
            machine,_,offset,length,align,*_=view.unpack(fmt,8+i*size)
            if offset<header or not length or align>31 or offset%(1<<align):
                raise ValueError("invalid fat slice")
            body=view.get(offset,length)
            if body[:4] not in MACH_MAGIC:
                raise ValueError("unsupported fat slice format")
            intervals.append((offset,offset+length))
            # Check overlap before costly parsing in the second pass.
            slices.append((machine,offset,length))
        intervals.sort()
        if any(intervals[i][0]<intervals[i-1][1] for i in range(1,len(intervals))):
            raise ValueError("overlapping fat slices")
        results=[]
        for machine,offset,length in slices:
            row=thin(view.get(offset,length))
            if row["machine"]!=machine:
                raise ValueError("slice machine mismatch")
            results.append(row)
        result={"format":"macho_universal","bytes":len(data),"sha256":hashlib.sha256(data).hexdigest(),
                "slices":results,"coverage":"partial" if any(r["coverage"]=="partial" for r in results) else "supported_structure_only"}
    return {"schema":"umber-finch.native-inventory/v1",**result,
            "limitations":["Structural bounds and literal markers only; no full executable validation.",
                           "Markers are static candidates, not executed behavior, privacy violations or transmission.",
                           "Native code never executes; opaque data, symbols and raw section names are not returned."]}


def inspect_file(path):
    audit=Audit(byte_limit=MAX_NATIVE,file_limit=1)
    with safe_open(path,audit) as (stream,size):
        if size>MAX_NATIVE:
            raise ValueError("native file budget")
        data=audit.read(stream,size)
        if len(data)!=size:
            raise ValueError("short native file")
        return inspect(data)
