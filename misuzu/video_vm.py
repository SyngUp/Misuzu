"""Pure-Python VM for the native video KD key/template chain.

This is a mechanical x86-64 VM lifted from a captured native
``KDProcessPersistentKeyWithAT`` trace.  It executes a compact predecoded
instruction table and a trimmed memory snapshot, with no native library,
ctypes/cffi, subprocess or third-party dependency.

The default data directory is ``$MISUZU_VIDEO_VM_DATA`` or
``~/.local/share/misuzu/video_vm``.
"""
from __future__ import annotations

import os, pickle, struct, time, zlib
from dataclasses import dataclass
from pathlib import Path

__all__ = ["KdProcessResult", "run_kd_process", "run_captured_default", "load_session_files", "DATA_DIR"]

DATA_DIR = Path(os.environ.get("MISUZU_VIDEO_VM_DATA", os.path.expanduser("~/.local/share/misuzu/video_vm")))

_LOADED = False
INSNS = None
PAGES = None
DEFAULT_SESSION_FILES = None


def _load_data():
    global _LOADED, INSNS, PAGES, DEFAULT_SESSION_FILES
    if _LOADED:
        return
    insns_p = DATA_DIR / "insns.z"
    pages_p = DATA_DIR / "pages.z"
    if not insns_p.exists() or not pages_p.exists():
        raise FileNotFoundError(
            "video VM data bundle not found in %s (set MISUZU_VIDEO_VM_DATA)" % DATA_DIR
        )
    INSNS = pickle.loads(zlib.decompress(insns_p.read_bytes()))
    PAGES = pickle.loads(zlib.decompress(pages_p.read_bytes()))
    sess_p = DATA_DIR / "session.z"
    DEFAULT_SESSION_FILES = (
        pickle.loads(zlib.decompress(sess_p.read_bytes())) if sess_p.exists() else {}
    )
    _LOADED = True


PAGE = 0x1000

# Embedded initial machine state at the captured entry point.
HITADDR = 0x7F6ABD3AB500
RETADDR = 0x7F6ABD1D4B8E
SP_TOP = 0x7FFDDFB92628
INIT_FLAGS = 0x246
INITIAL_REGS = {
    'rax': 0x334, 'rbx': 0x55a994e96470, 'rcx': 0, 'rdx': 0x334,
    'rbp': 0x7ffddfb92770, 'rsp': 0x7ffddfb92590,
    'rdi': 0x9a79eb32fbd50c9e, 'rsi': 0x55a994e96470, 'r8': 0,
    'r9': 0x55a994e909c0, 'r10': 0x7f6ac095c780, 'r11': 0x246,
    'r12': 0x7ffddfb92718, 'r13': 0x7ffddfb92930,
    'r14': 0x9a79eb32fbd50c9e, 'r15': 0x55a994da1128,
}
PK_PTR = INITIAL_REGS['rsi']
OUT_PTR = INITIAL_REGS['r9']
KSA_BASE = 0x7FFDDFB66A50
KSA_LEN = 0x2B10
FINAL_RET = RETADDR

GPR = ['rax','rcx','rdx','rbx','rsp','rbp','rsi','rdi','r8','r9','r10','r11','r12','r13','r14','r15']
subs = {
 'al':(0,1),'cl':(1,1),'dl':(2,1),'bl':(3,1),'spl':(4,1),'bpl':(5,1),'sil':(6,1),'dil':(7,1),
 'ah':(0x80,1),'ch':(0x81,1),'dh':(0x82,1),'bh':(0x83,1),
 'ax':(0,2),'cx':(1,2),'dx':(2,2),'bx':(3,2),'sp':(4,2),'bp':(5,2),'si':(6,2),'di':(7,2),
 'eax':(0,4),'ecx':(1,4),'edx':(2,4),'ebx':(3,4),'esp':(4,4),'ebp':(5,4),'esi':(6,4),'edi':(7,4),
 'r8b':(8,1),'r9b':(9,1),'r10b':(10,1),'r11b':(11,1),'r12b':(12,1),'r13b':(13,1),'r14b':(14,1),'r15b':(15,1),
 'r8w':(8,2),'r9w':(9,2),'r10w':(10,2),'r11w':(11,2),'r12w':(12,2),'r13w':(13,2),'r14w':(14,2),'r15w':(15,2),
 'r8d':(8,4),'r9d':(9,4),'r10d':(10,4),'r11d':(11,4),'r12d':(12,4),'r13d':(13,4),'r14d':(14,4),'r15d':(15,4),
}
def res_reg(nm):
    if nm in subs:
        return subs[nm][0]
    if nm in GPR:
        return GPR.index(nm)
    if nm.startswith('xmm'):
        return ('xmm', int(nm[3:]))
    raise KeyError('reg ' + nm)

page_data = {}
mem_pages = {}
alloc_ptr = [0x600000000000]
ALLOC_BASE = 0x600000000000
TLS_BASE = 0x500000000000

# host libc stub addresses in this snapshot
LIBC_BASE = 0x7F6AC0200000
LIBC_ADDR = {
    LIBC_BASE + 0x27b20: '__errno_location',
    LIBC_BASE + 0x9d800: 'pthread_once',
    LIBC_BASE + 0x9dee0: 'pthread_rwlock_destroy',
    LIBC_BASE + 0x9def0: 'pthread_rwlock_init',
    LIBC_BASE + 0x9df30: 'pthread_rwlock_rdlock',
    LIBC_BASE + 0x9e890: 'pthread_rwlock_unlock',
    LIBC_BASE + 0x9ea50: 'pthread_rwlock_wrlock',
    LIBC_BASE + 0xa8960: 'malloc',
    LIBC_BASE + 0xa8e50: 'free',
    LIBC_BASE + 0x10ab50: 'close',
    LIBC_BASE + 0x110ec0: 'open64',
    LIBC_BASE + 0x188b80: 'strcmp',
}
errno_addr = TLS_BASE + 0x8000
TRAMP = 0x400000000000
once_state = {'retaddr': 0, 'retrsp': 0, 'count': 0}


class VFile:
    __slots__ = ('data', 'pos', 'writable')
    def __init__(self, data, writable):
        self.data = bytearray(data)
        self.pos = 0
        self.writable = writable


class VFS:
    files = {}
    fds = {}
    next_fd = 1000

    @classmethod
    def reset(cls, files=None):
        cls.files = {os.path.basename(k): bytearray(v) for k, v in (files or {}).items()}
        cls.fds = {}
        cls.next_fd = 1000

    @classmethod
    def open(cls, path, flags):
        name = os.path.basename(path)
        if name not in cls.files:
            cls.files[name] = bytearray()
        writable = bool(flags & (os.O_WRONLY | os.O_RDWR))
        if flags & 0x200:  # O_TRUNC
            cls.files[name].clear()
        fd = cls.next_fd; cls.next_fd += 1
        cls.fds[fd] = VFile(cls.files[name], writable)
        return fd

    @classmethod
    def _file(cls, fd):
        return cls.fds.get(fd)

    @classmethod
    def read(cls, fd, n):
        f = cls._file(fd)
        if not f: return b''
        data = bytes(f.data[f.pos:f.pos + max(0, min(n, 1 << 20))])
        f.pos += len(data)
        return data

    @classmethod
    def write(cls, fd, data):
        f = cls._file(fd)
        if not f: return 0
        if not f.writable: return 0xfffffffffffffff7
        if f.pos > len(f.data):
            f.data.extend(b'\x00' * (f.pos - len(f.data)))
        end = f.pos + len(data)
        if end > len(f.data):
            f.data.extend(b'\x00' * (end - len(f.data)))
        f.data[f.pos:end] = data
        f.pos = end
        return len(data)

    @classmethod
    def close(cls, fd):
        f = cls.fds.pop(fd, None)
        if f is not None:
            # keep written contents for later opens in the same run
            for name, data in cls.files.items():
                if data is f.data:
                    break

    @classmethod
    def stat_fill(cls, size):
        b = bytearray(144)
        struct.pack_into('<Q', b, 16, 1)
        struct.pack_into('<I', b, 24, 0o100600)
        struct.pack_into('<Q', b, 48, size)
        struct.pack_into('<Q', b, 56, 4096)
        struct.pack_into('<Q', b, 64, (size + 511) // 512)
        return bytes(b)

    @classmethod
    def stat(cls, fd):
        f = cls._file(fd)
        if not f: return None
        # find live backing bytes
        return cls.stat_fill(len(f.data))

    @classmethod
    def stat_path(cls, path):
        name = os.path.basename(path)
        if name in cls.files:
            return cls.stat_fill(len(cls.files[name]))
        return cls.stat_fill(0)


def get_page(page):
    p = mem_pages.get(page)
    if p is None:
        p = bytearray(PAGES.get(page, b'\\x00' * PAGE))
        if len(p) < PAGE:
            p.extend(b'\\x00' * (PAGE - len(p)))
        mem_pages[page] = p
    return p


def mem_read(addr, n):
    out = bytearray()
    while n > 0:
        page = addr & ~0xFFF; off = addr & 0xFFF
        take = min(n, PAGE - off)
        p = get_page(page); out += p[off:off + take]
        addr += take; n -= take
    return bytes(out)


def mem_write(addr, data):
    i = 0; n = len(data)
    while i < n:
        page = (addr + i) & ~0xFFF; off = (addr + i) & 0xFFF
        take = min(n - i, PAGE - off)
        p = get_page(page); p[off:off + take] = data[i:i + take]
        i += take


def mem_u(addr, n):
    return int.from_bytes(mem_read(addr, n), 'little')


def mem_w(addr, n, v):
    mem_write(addr, (v & ((1 << (8 * n)) - 1)).to_bytes(n, 'little'))


def read_cstr(addr):
    b = bytearray()
    while len(b) < 4096:
        c = mem_u(addr + len(b), 1)
        if c == 0:
            break
        b.append(c)
    return bytes(b)


_TERM = {'jmp', 'ret', 'call', 'je', 'jne', 'jb', 'jbe', 'ja', 'jae', 'jg', 'jge', 'jl', 'jle', 'js', 'jns', 'jo', 'jno', 'jp', 'jnp'}

block_cache = {}


def decode_block(addr):
    out = []; pc = addr
    while True:
        mn, ops, size = INSNS[pc]
        out.append((mn, ops, size, pc))
        pc += size
        if mn in _TERM:
            break
        if len(out) > 100000:
            raise RuntimeError('block too long at ' + hex(addr))
    return out


def get_block(addr):
    b = block_cache.get(addr)
    if b is None:
        b = decode_block(addr); block_cache[addr] = b
    return b


@dataclass(frozen=True)
class KdProcessResult:
    status: int
    token: int
    ksa_context: bytes


def load_session_files(directory):
    p = Path(directory)
    out = {}
    for name in ('adi.pb', 'fsi.pdat'):
        f = p / name
        if f.exists():
            out[name] = f.read_bytes()
    for f in p.iterdir():
        if f.is_file() and len(f.name) >= 32 and all(c in '0123456789ABCDEF' for c in f.name):
            out[f.name] = f.read_bytes()
    return out


class Ctx:
    __slots__=('r','xmm','cf','pf','af','zf','sf','of','df','icount','fault')
    def __init__(self):
        self.r=[0]*16; self.xmm=[[0]*16 for _ in range(16)]
        self.cf=self.pf=self.af=self.zf=self.sf=self.of=self.df=False
        self.icount=0; self.fault=None
    def g(self,rid,w):
        if isinstance(rid,tuple): return 0
        if rid&0x80: return (self.r[rid&0x7f]>>8)&0xff
        v=self.r[rid]
        if w==1: return v&0xff
        if w==2: return v&0xffff
        if w==4: return v&0xffffffff
        return v
    def s(self,rid,w,v):
        if isinstance(rid,tuple):
            arr=self.xmm[rid[1]]; vv=v & ((1<<(8*min(w,16)))-1)
            bs=vv.to_bytes(w,'little') if w<=16 else b''
            for i in range(min(w,16)): arr[i]=bs[i] if i<len(bs) else 0
            return
        if rid&0x80:
            i=rid&0x7f; self.r[i]=(self.r[i]&~0xff00)|((v&0xff)<<8); return
        i=rid
        if w==1: self.r[i]=(self.r[i]&~0xff)|(v&0xff)
        elif w==2: self.r[i]=(self.r[i]&~0xffff)|(v&0xffff)
        elif w==4: self.r[i]=v&0xffffffff
        else: self.r[i]=v&0xffffffffffffffff
    def set_szp(self,res,w):
        bits=w*8; mask=(1<<bits)-1; res&=mask
        self.zf=(res==0); self.sf=((res>>(bits-1))&1)!=0
        self.pf=((res&0xff).bit_count()%2==0)
    def alu_add(self,w,a,b,cy=0):
        bits=w*8; mask=(1<<bits)-1 if bits<64 else (1<<64)-1
        wide=a+b+cy; res=wide&mask
        self.cf=((wide>>bits)&1)!=0; self.af=(((a^b^res)>>4)&1)!=0
        sign=1<<(bits-1); self.of=(((a^res)&(b^res)&sign)!=0)
        self.set_szp(res,w); return res
    def alu_sub(self,w,a,b,br=0):
        bits=w*8; mask=(1<<bits)-1 if bits<64 else (1<<64)-1
        res=(a-b-br)&mask
        self.cf=(a < b+br); self.af=(((a^b^res)>>4)&1)!=0
        sign=1<<(bits-1); self.of=(((a^b)&(a^res)&sign)!=0)
        self.set_szp(res,w); return res
    def alu_logic(self,w,res):
        bits=w*8; mask=(1<<bits)-1 if bits<64 else (1<<64)-1
        res&=mask; self.cf=self.of=self.af=False; self.set_szp(res,w); return res
    def alu_inc(self,w,a):
        cf=self.cf; r=self.alu_add(w,a,1); self.cf=cf; return r
    def alu_dec(self,w,a):
        cf=self.cf; r=self.alu_sub(w,a,1); self.cf=cf; return r
    def alu_neg(self,w,a):
        bits=w*8; mask=(1<<bits)-1 if bits<64 else (1<<64)-1
        r=self.alu_sub(w,0,a); self.cf=((a&mask)!=0); return r
    def alu_shl(self,w,a,count):
        bits=w*8; mask=(1<<bits)-1 if bits<64 else (1<<64)-1
        cnt=count&(0x3f if bits==64 else 0x1f); a&=mask
        if cnt==0: return a
        self.af=False
        if cnt>=bits:
            self.cf=(cnt==bits and (a&1)!=0); self.of=False; self.set_szp(0,w); return 0
        res=(a<<cnt)&mask; self.cf=((a>>(bits-cnt))&1)!=0
        self.of=((res>>(bits-1))&1)!=int(self.cf)
        if cnt>1: self.of=((res>>(bits-1))&1)!=((a>>(bits-cnt))&1)
        self.set_szp(res,w); return res
    def alu_shr(self,w,a,count):
        bits=w*8; mask=(1<<bits)-1 if bits<64 else (1<<64)-1
        cnt=count&(0x3f if bits==64 else 0x1f); a&=mask
        if cnt==0: return a
        self.af=False
        if cnt>=bits:
            self.cf=(cnt==bits and ((a>>(bits-1))&1)!=0); self.of=False; self.set_szp(0,w); return 0
        res=a>>cnt; self.cf=((a>>(cnt-1))&1)!=0; self.of=((a>>(bits-1))&1)!=0; self.set_szp(res,w); return res
    def alu_sar(self,w,a,count):
        bits=w*8; mask=(1<<bits)-1 if bits<64 else (1<<64)-1
        cnt=count&(0x3f if bits==64 else 0x1f); a&=mask
        if cnt==0: return a
        self.af=False; sign=((a>>(bits-1))&1)!=0
        if cnt>=bits:
            self.cf=sign; self.of=False; res=mask if sign else 0; self.set_szp(res,w); return res
        sa=a-(1<<bits) if sign else a; res=(sa>>cnt)&mask
        self.cf=((a>>(cnt-1))&1)!=0; self.of=False; self.set_szp(res,w); return res
    def alu_rol(self,w,a,count):
        bits=w*8; mask=(1<<bits)-1 if bits<64 else (1<<64)-1
        cnt=(count&(0x3f if bits==64 else 0x1f))%bits; a&=mask
        if cnt==0: return a
        res=((a<<cnt)|(a>>(bits-cnt)))&mask; self.cf=(res&1)!=0
        self.of=((res>>(bits-1))&1)!=int(self.cf); return res
    def alu_ror(self,w,a,count):
        bits=w*8; mask=(1<<bits)-1 if bits<64 else (1<<64)-1
        cnt=(count&(0x3f if bits==64 else 0x1f))%bits; a&=mask
        if cnt==0: return a
        res=((a>>cnt)|(a<<(bits-cnt)))&mask; self.cf=((res>>(bits-1))&1)!=0
        self.of=((res>>(bits-1))&1)!=((res>>(bits-2))&1); return res
    def alu_shld(self,w,a,b,count):
        bits=w*8; mask=(1<<bits)-1 if bits<64 else (1<<64)-1; cnt=count%bits; a&=mask; b&=mask
        if cnt==0: return a
        res=((a<<cnt)|(b>>(bits-cnt)))&mask; self.cf=((a>>(bits-cnt))&1)!=0
        self.of=((res>>(bits-1))&1)!=((a>>(bits-1))&1); self.set_szp(res,w); return res
    def alu_shrd(self,w,a,b,count):
        bits=w*8; mask=(1<<bits)-1 if bits<64 else (1<<64)-1; cnt=count%bits; a&=mask; b&=mask
        if cnt==0: return a
        res=((a>>cnt)|(b<<(bits-cnt)))&mask; self.cf=((a>>(cnt-1))&1)!=0
        self.of=((res>>(bits-1))&1)!=((a>>(bits-1))&1); self.set_szp(res,w); return res
    def sext(self,v,w):
        v &= (1<<(w*8))-1; return v-(1<<(w*8)) if v&(1<<(w*8-1)) else v
    def cond(self,cc):
        if cc=='e': return self.zf
        if cc=='ne': return not self.zf
        if cc=='b': return self.cf
        if cc=='ae': return not self.cf
        if cc=='be': return self.cf or self.zf
        if cc=='a': return (not self.cf) and (not self.zf)
        if cc=='l': return self.sf!=self.of
        if cc=='ge': return self.sf==self.of
        if cc=='le': return self.zf or (self.sf!=self.of)
        if cc=='g': return (not self.zf) and (self.sf==self.of)
        if cc=='s': return self.sf
        if cc=='ns': return not self.sf
        if cc=='o': return self.of
        if cc=='no': return not self.of
        if cc=='p': return self.pf
        if cc=='np': return not self.pf
        raise KeyError('cc '+cc)
    def rdflags(self):
        v=0x202
        if self.cf:v|=1
        if self.pf:v|=4
        if self.af:v|=0x10
        if self.zf:v|=0x40
        if self.sf:v|=0x80
        if self.df:v|=0x400
        if self.of:v|=0x800
        return v
    def wrflags(self,v):
        self.cf=bool(v&1); self.pf=bool(v&4); self.af=bool(v&0x10); self.zf=bool(v&0x40); self.sf=bool(v&0x80); self.df=bool(v&0x400); self.of=bool(v&0x800)

# memory helpers
def ea(ctx,op):
    if op[0]!='m': raise RuntimeError('ea nondmem')
    _,base,index,scale,disp,width,seg=op
    if isinstance(base,tuple) and base[0]=='abs': addr=base[1]
    else:
        addr=disp
        if base is not None:
            rid=res_reg(base); addr+=ctx.g(rid,8)
        if index is not None:
            rid=res_reg(index); addr+=ctx.g(rid,8)*scale
    addr &= 0xffffffffffffffff
    if seg=='fs': addr=(TLS_BASE+addr)&0xffffffffffffffff
    return addr
def read_op(ctx,op,w=None):
    k=op[0]
    if k=='r':
        rid=op[1];
        if isinstance(rid,tuple) and rid[0]=='xmm':
            return int.from_bytes(bytes(ctx.xmm[rid[1]]),'little')
        return ctx.g(rid, w or op[2])
    if k=='i': return op[1] & ((1<<(8*(w or op[2])))-1)
    if k=='m': return mem_u(ea(ctx,op), w or op[5])
    raise RuntimeError('op')
def write_op(ctx,op,val,w=None):
    k=op[0]
    if k=='r':
        rid=op[1]
        if isinstance(rid,tuple) and rid[0]=='xmm':
            vv=val & ((1<<128)-1); arr=ctx.xmm[rid[1]]
            bs=vv.to_bytes(16,'little')
            for i in range(16): arr[i]=bs[i]
            return
        ctx.s(rid,w or op[2],val); return
    if k=='m':
        mem_w(ea(ctx,op), w or op[5], val); return
    raise RuntimeError('writeop')
def read_xmm(ctx,op):
    if op[0]=='r': return bytes(ctx.xmm[op[1][1]])
    return mem_read(ea(ctx,op),16)
def write_xmm(ctx,op,bs):
    bs=bytes(bs)
    if len(bs)<16: bs=bs+b'\x00'*(16-len(bs))
    if op[0]=='r': ctx.xmm[op[1][1]]=list(bs[:16])
    else: mem_write(ea(ctx,op),bs[:16])

# SSE helpers
def _u(bs,off,n): return int.from_bytes(bs[off:off+n],'little')
def _p(bs,off,n,v): bs[off:off+n]=(v & ((1<<(8*n))-1)).to_bytes(n,'little')
def simd_lanes(a,b,n):
    o=bytearray(16); mask=(1<<(8*n))-1
    for i in range(0,16,n): _p(o,i,n,(_u(a,i,n)+_u(b,i,n))&mask)
    return bytes(o)
def paddd(a,b): return simd_lanes(a,b,4)
def psubd(a,b):
    o=bytearray(16)
    for i in range(0,16,4): _p(o,i,4,(_u(a,i,4)-_u(b,i,4))&0xffffffff)
    return bytes(o)
def paddb(a,b): return bytes((x+y)&0xff for x,y in zip(a,b))
def paddw(a,b): return simd_lanes(a,b,2)
def paddq(a,b): return simd_lanes(a,b,8)
def psubq(a,b):
    o=bytearray(16)
    for i in range(0,16,8): _p(o,i,8,(_u(a,i,8)-_u(b,i,8))&((1<<64)-1))
    return bytes(o)
def pmulld(a,b):
    o=bytearray(16)
    for i in range(0,16,4): _p(o,i,4,(_u(a,i,4)*_u(b,i,4))&0xffffffff)
    return bytes(o)
def pmullw(a,b):
    o=bytearray(16)
    for i in range(0,16,2): _p(o,i,2,(_u(a,i,2)*_u(b,i,2))&0xffff)
    return bytes(o)
def packusdw(a,b):
    o=bytearray(16)
    for i in range(4):
        x=_u(a,i*4,4); x=x-(1<<32) if x&(1<<31) else x
        y=_u(b,i*4,4); y=y-(1<<32) if y&(1<<31) else y
        _p(o,i*2,2,max(0,min(65535,x))); _p(o,8+i*2,2,max(0,min(65535,y)))
    return bytes(o)
def packuswb(a,b):
    o=bytearray(16)
    for i in range(8):
        x=_u(a,i*2,2); x=x-(1<<16) if x&(1<<15) else x
        y=_u(b,i*2,2); y=y-(1<<16) if y&(1<<15) else y
        o[i]=max(0,min(255,x)); o[8+i]=max(0,min(255,y))
    return bytes(o)
def pshufd(a,imm):
    o=bytearray(16)
    for i in range(4):
        sel=(imm>>(2*i))&3; o[i*4:i*4+4]=a[sel*4:sel*4+4]
    return bytes(o)
def pshufb(a,mask):
    o=bytearray(16)
    for i in range(16): o[i]=0 if (mask[i]&0x80) else a[mask[i]&0x0f]
    return bytes(o)
def pmovzxbd(a):
    o=bytearray(16)
    for i in range(4): _p(o,i*4,4,a[i])
    return bytes(o)
def pmovzxbw(a):
    o=bytearray(16)
    for i in range(8): _p(o,i*2,2,a[i])
    return bytes(o)
def pmovzxdq(a):
    o=bytearray(16)
    for i in range(2): _p(o,i*8,8,_u(a,i*4,4))
    return bytes(o)
def pmovzxwd(a):
    o=bytearray(16)
    for i in range(4): _p(o,i*4,4,_u(a,i*2,2))
    return bytes(o)
def pmovsxdq(a):
    o=bytearray(16)
    for i in range(2):
        v=_u(a,i*4,4); v=v-(1<<32) if v&(1<<31) else v; _p(o,i*8,8,v)
    return bytes(o)
def pminud(a,b):
    o=bytearray(16)
    for i in range(0,16,4): _p(o,i,4,min(_u(a,i,4),_u(b,i,4)))
    return bytes(o)
def pcmpeqd(a,b):
    o=bytearray(16)
    for i in range(0,16,4): _p(o,i,4,0xffffffff if a[i:i+4]==b[i:i+4] else 0)
    return bytes(o)
def pcmpgtd(a,b):
    o=bytearray(16)
    for i in range(0,16,4):
        x=_u(a,i,4); y=_u(b,i,4); x=x-(1<<32) if x&(1<<31) else x; y=y-(1<<32) if y&(1<<31) else y
        _p(o,i,4,0xffffffff if x>y else 0)
    return bytes(o)
def pcmpgtq(a,b):
    o=bytearray(16)
    for i in range(0,16,8):
        x=_u(a,i,8); y=_u(b,i,8); x=x-(1<<64) if x&(1<<63) else x; y=y-(1<<64) if y&(1<<63) else y
        _p(o,i,8,(1<<64)-1 if x>y else 0)
    return bytes(o)
def punpcklqdq(a,b):
    return a[:8]+b[:8]
def punpckhdq(a,b):
    o=bytearray(16)
    for i in range(2):
        o[i*8:i*8+4]=a[8+i*4:12+i*4]
        o[i*8+4:i*8+8]=b[8+i*4:12+i*4]
    return bytes(o)
def punpckhbw(a,b):
    o=bytearray(16)
    for i in range(8): o[2*i]=a[8+i]; o[2*i+1]=b[8+i]
    return bytes(o)
def punpcklbw(a,b):
    o=bytearray(16)
    for i in range(8): o[2*i]=a[i]; o[2*i+1]=b[i]
    return bytes(o)
def pand(a,b): return bytes(x&y for x,y in zip(a,b))
def por(a,b): return bytes(x|y for x,y in zip(a,b))
def pxor(a,b): return bytes(x^y for x,y in zip(a,b))
def pslld(a,n):
    o=bytearray(16)
    for i in range(0,16,4): _p(o,i,4,0 if n>=32 else (_u(a,i,4)<<n)&0xffffffff)
    return bytes(o)
def psrld(a,n):
    o=bytearray(16)
    for i in range(0,16,4): _p(o,i,4,0 if n>=32 else _u(a,i,4)>>n)
    return bytes(o)
def psllq(a,n):
    o=bytearray(16)
    for i in range(0,16,8): _p(o,i,8,0 if n>=64 else (_u(a,i,8)<<n)&((1<<64)-1))
    return bytes(o)
def psrlq(a,n):
    o=bytearray(16)
    for i in range(0,16,8): _p(o,i,8,0 if n>=64 else _u(a,i,8)>>n)
    return bytes(o)
def psllw(a,n):
    o=bytearray(16)
    for i in range(0,16,2): _p(o,i,2,0 if n>=16 else (_u(a,i,2)<<n)&0xffff)
    return bytes(o)
def and_ps(a,b): return bytes(x&y for x,y in zip(a,b))
def or_ps(a,b): return bytes(x|y for x,y in zip(a,b))
def xor_ps(a,b): return bytes(x^y for x,y in zip(a,b))

def do_libc(ctx,pc):
    name=LIBC_ADDR.get(pc)
    if name is None: return False
    rsp=ctx.r[4]; retaddr=mem_u(rsp,8)
    def ret(v=0):
        ctx.r[4]=(rsp+8)&0xffffffffffffffff; ctx.r[0]=v&0xffffffffffffffff; return retaddr
    if name=='__errno_location': return ret(errno_addr)
    if name in ('pthread_rwlock_wrlock','pthread_rwlock_rdlock','pthread_rwlock_unlock','pthread_rwlock_init','pthread_rwlock_destroy','pthread_mutex_lock','pthread_mutex_unlock'):
        return ret(0)
    if name=='malloc':
        n=(ctx.r[7]+15)&~15; p=alloc_ptr[0]; alloc_ptr[0]+=n; return ret(p)
    if name=='free': return ret(0)
    if name=='pthread_once':
        once=ctx.r[7]; init=ctx.r[6]; val=mem_u(once,4)
        if val!=0: return ret(0)
        mem_w(once,4,2)
        once_state['retaddr']=retaddr; once_state['retrsp']=rsp; once_state['count']+=1
        nrsp=rsp-8; mem_w(nrsp,8,TRAMP)
        ctx.r[4]=nrsp; return init
    if name=='strcmp':
        a=read_cstr(ctx.r[7]); b=read_cstr(ctx.r[6])
        return ret(0 if a==b else (1 if a>b else 0xffffffffffffffff))
    if name=='open64':
        path=read_cstr(ctx.r[7]).decode('utf-8','replace'); flags=ctx.r[6]&0xffffffff
        fd=VFS.open(path,flags)
        return ret(fd&0xffffffffffffffff)
    if name=='close':
        VFS.close(ctx.r[7]); return ret(0)
    return False

# syscall emulation (bionic x86_64)
def do_syscall(ctx):
    nr=ctx.r[0]; rdi=ctx.r[7]; rsi=ctx.r[6]; rdx=ctx.r[2]
    val=0
    if nr==73: val=0
    elif nr==0:
        data=VFS.read(rdi,rdx); val=len(data)
        if data: mem_write(rsi,data)
    elif nr==1:
        data=mem_read(rsi,min(rdx,1<<20)); val=VFS.write(rdi,data)
    elif nr==3:
        VFS.close(rdi); val=0
    elif nr==5:
        b=VFS.stat(rdi)
        if b is None: val=0xfffffffffffffff7
        else: mem_write(rsi,b); val=0
    elif nr==95: val=0o22
    elif nr==96:
        ns=time.time_ns(); mem_write(rdi,struct.pack('<QQ',ns//10**9,(ns%10**9)//1000))
        if rsi: mem_write(rsi,b'\x00'*8)
        val=0
    elif nr==228:
        ns=time.monotonic_ns() if rdi==1 else time.time_ns()
        mem_write(rsi,struct.pack('<QQ',ns//10**9,ns%10**9)); val=0
    elif nr==257:
        path=read_cstr(rsi).decode('utf-8','replace'); fd=VFS.open(path,rdx&0xffffffff); val=fd&0xffffffffffffffff
    elif nr==262:
        path=read_cstr(rsi).decode('utf-8','replace') if rsi else None
        b=VFS.stat_path(path) if path else VFS.stat(rdi)
        if b is None: val=0xfffffffffffffffe
        else: mem_write(rdx,b); val=0
    elif nr==318:
        mem_write(rdi,b'\x00'*min(rdx,1<<20)); val=rdx
    else:
        val=0xfffffffffffffff2
    ctx.r[0]=val&0xffffffffffffffff

def infix(cc): return cc

def exec_ins(ctx,ins):
    mn,ops,size,addr=ins
    # helpers
    def rop(i,w=None): return read_op(ctx,ops[i],w)
    def wop(i,v,w=None): write_op(ctx,ops[i],v,w)
    if mn in ('nop','endbr64'): return addr+size,False
    if mn=='syscall':
        do_syscall(ctx); return addr+size,False
    if mn=='rdtsc':
        ctx.icount+=1
        ctx.r[0]=ctx.icount&0xffffffff; ctx.r[2]=(ctx.icount>>32)&0xffffffff; return addr+size,False
    if mn=='push':
        v=rop(0,8); rsp=(ctx.r[4]-8)&0xffffffffffffffff; mem_w(rsp,8,v); ctx.r[4]=rsp; return addr+size,False
    if mn=='pop':
        rsp=ctx.r[4]; v=mem_u(rsp,8); ctx.r[4]=(rsp+8)&0xffffffffffffffff; wop(0,v,8); return addr+size,False
    if mn=='leave':
        ctx.r[4]=ctx.r[5]; rsp=ctx.r[4]; ctx.r[5]=mem_u(rsp,8); ctx.r[4]=(rsp+8)&0xffffffffffffffff; return addr+size,False
    if mn=='call':
        tgt=rop(0,8)
        rsp=(ctx.r[4]-8)&0xffffffffffffffff; mem_w(rsp,8,addr+size); ctx.r[4]=rsp
        return tgt,True
    if mn=='ret':
        rsp=ctx.r[4]; tgt=mem_u(rsp,8); ctx.r[4]=(rsp+8)&0xffffffffffffffff
        if ops:
            imm=ops[0][1]; ctx.r[4]=(ctx.r[4]+imm)&0xffffffffffffffff
        return tgt,True
    if mn in ('jmp',):
        tgt=rop(0,8); return tgt,True
    jccmap={'je':'e','jne':'ne','jb':'b','jae':'ae','jbe':'be','ja':'a','jl':'l','jge':'ge','jle':'le','jg':'g','js':'s','jns':'ns','jo':'o','jno':'no','jp':'p','jnp':'np'}
    if mn in jccmap:
        tgt=ops[0][1]
        return (tgt,True) if ctx.cond(jccmap[mn]) else (addr+size,False)
    if mn.startswith('cmov'):
        cc=mn[4:]
        if ctx.cond(cc): wop(0,rop(1,ops[0][2]),ops[0][2])
        return addr+size,False
    if mn.startswith('set'):
        cc=mn[3:]
        wop(0,1 if ctx.cond(cc) else 0,1); return addr+size,False
    if mn in ('mov','movabs'):
        w=ops[0][2] if ops[0][0]!='m' else ops[0][5]
        v=rop(1,w); wop(0,v,w); return addr+size,False
    if mn=='movzx':
        sw=ops[1][2] if ops[1][0]!='m' else ops[1][5]; dw=ops[0][2] if ops[0][0]!='m' else ops[0][5]
        wop(0,rop(1,sw)&((1<<(8*sw))-1),dw); return addr+size,False
    if mn in ('movsx','movsxd'):
        sw=ops[1][2] if ops[1][0]!='m' else ops[1][5]; dw=ops[0][2] if ops[0][0]!='m' else ops[0][5]
        v=rop(1,sw); sv=ctx.sext(v,sw); wop(0,sv&((1<<(8*dw))-1),dw); return addr+size,False
    if mn=='lea':
        a=ea(ctx,ops[1]); wop(0,a,ops[0][2]); return addr+size,False
    if mn in ('add','sub','adc','sbb','and','or','xor','cmp','test'):
        w=ops[0][2] if ops[0][0]!='m' else ops[0][5]
        if mn=='test':
            a=rop(0,w); b=rop(1,w); ctx.alu_logic(w,a&b); return addr+size,False
        if mn=='cmp':
            a=rop(0,w); b=rop(1,w); ctx.alu_sub(w,a,b); return addr+size,False
        a=rop(0,w); b=rop(1,w)
        if mn=='add': res=ctx.alu_add(w,a,b)
        elif mn=='adc': res=ctx.alu_add(w,a,b,int(ctx.cf))
        elif mn=='sub': res=ctx.alu_sub(w,a,b)
        elif mn=='sbb': res=ctx.alu_sub(w,a,b,int(ctx.cf))
        elif mn=='and': res=ctx.alu_logic(w,a&b)
        elif mn=='or': res=ctx.alu_logic(w,a|b)
        elif mn=='xor': res=ctx.alu_logic(w,a^b)
        wop(0,res,w); return addr+size,False
    if mn=='neg':
        w=ops[0][2] if ops[0][0]!='m' else ops[0][5]; wop(0,ctx.alu_neg(w,rop(0,w)),w); return addr+size,False
    if mn=='not':
        w=ops[0][2] if ops[0][0]!='m' else ops[0][5]; wop(0,~rop(0,w),w); return addr+size,False
    if mn in ('shl','shr','sar','rol','ror'):
        w=ops[0][2] if ops[0][0]!='m' else ops[0][5]; a=rop(0,w); cnt=rop(1,1)
        f={'shl':ctx.alu_shl,'shr':ctx.alu_shr,'sar':ctx.alu_sar,'rol':ctx.alu_rol,'ror':ctx.alu_ror}[mn]
        wop(0,f(w,a,cnt),w); return addr+size,False
    if mn in ('shld','shrd'):
        w=ops[0][2] if ops[0][0]!='m' else ops[0][5]; a=rop(0,w); b=rop(1,w); cnt=rop(2,1)
        wop(0,(ctx.alu_shld if mn=='shld' else ctx.alu_shrd)(w,a,b,cnt),w); return addr+size,False
    if mn in ('imul','mul'):
        if len(ops)==1:
            w=ops[0][2] if ops[0][0]!='m' else ops[0][5]
            a=ctx.g(0,w); b=rop(0,w)
            if mn=='mul':
                bits=w*8; mask=(1<<bits)-1
                p=(a&mask)*(b&mask); lo=p&mask; hi=(p>>bits)&mask
                if w==1: ctx.s(0,2,(lo&0xff)|((hi&0xff)<<8))
                else: ctx.s(0,w,lo); ctx.s(2,w,hi)
                ov=(hi!=0); ctx.cf=ctx.of=ov
            else:
                sa=ctx.sext(a,w); sb=ctx.sext(b,w); p=sa*sb; bits=w*8; mask=(1<<bits)-1
                lo=p&mask; hi=(p>>bits)&mask
                if w==1: ctx.s(0,2,(lo&0xff)|((hi&0xff)<<8))
                else: ctx.s(0,w,lo); ctx.s(2,w,hi)
                ov=(ctx.sext(lo,w)!=p); ctx.cf=ctx.of=ov
            return addr+size,False
        elif len(ops)==2:
            w=ops[0][2] if ops[0][0]!='m' else ops[0][5]; a=rop(0,w); b=rop(1,w)
            p=ctx.sext(a,w)*ctx.sext(b,w); mask=(1<<(8*w))-1; res=p&mask
            ov=ctx.sext(res,w)!=p; ctx.cf=ctx.of=ov; ctx.set_szp(res,w); wop(0,res,w); return addr+size,False
        else:
            w=ops[0][2] if ops[0][0]!='m' else ops[0][5]; b=rop(1,w); imm=ops[2][1]; p=ctx.sext(b,w)*ctx.sext(imm,w); mask=(1<<(8*w))-1; res=p&mask
            ov=ctx.sext(res,w)!=p; ctx.cf=ctx.of=ov; ctx.set_szp(res,w); wop(0,res,w); return addr+size,False
    if mn in ('div','idiv'):
        w=ops[0][2] if ops[0][0]!='m' else ops[0][5]; d=rop(0,w); bits=w*8; mask=(1<<bits)-1 if bits<64 else (1<<64)-1
        if d==0: ctx.fault='div0'; return addr+size,False
        if w==1:
            ax=ctx.g(0,2); d8=d&0xff
            if mn=='div':
                q=ax//d8; r=ax%d8
                if q>0xff: ctx.fault='divoverflow'; return addr+size,False
            else:
                div=ax-(1<<16) if ax&(1<<15) else ax; dd=d8-256 if d8&0x80 else d8
                q=int(div/dd); r=div-q*dd
                if q< -128 or q>127: ctx.fault='divoverflow'; return addr+size,False
                q&=0xff; r&=0xff
            ctx.s(0,1,q); ctx.s(0x80,1,r&0xff)
        else:
            hi=ctx.g(2,w); lo=ctx.g(0,w)
            if mn=='div':
                dividend=((hi&mask)<<bits)|(lo&mask); q=dividend//(d&mask); r=dividend%(d&mask)
                if q>mask: ctx.fault='divoverflow'; return addr+size,False
            else:
                sh=bits; div=((ctx.sext(hi,w)<<sh)|(lo&mask)); dd=ctx.sext(d,w)
                # Rust uses signed hi << bits | lo as signed
                if bits==64:
                    div=((ctx.sext(hi,8)<<64)|(lo&((1<<64)-1)))
                q=int(div/dd); r=div-q*dd
                qmin=-(1<<(bits-1)); qmax=(1<<(bits-1))-1
                if q<qmin or q>qmax: ctx.fault='divoverflow'; return addr+size,False
                q&=mask; r&=mask
            ctx.s(0,w,q); ctx.s(2,w,r)
        return addr+size,False
    if mn=='bswap':
        w=ops[0][2] if ops[0][0]!='m' else ops[0][5]; v=rop(0,w); wop(0,int.from_bytes(v.to_bytes(w,'little'),'big'),w); return addr+size,False
    if mn=='cdqe':
        ctx.r[0]=ctx.sext(ctx.r[0]&0xffffffff,4)&0xffffffffffffffff; return addr+size,False
    # SSE moves
    if mn in ('movdqa','movdqu','movaps','movups','movapd'):
        sign=read_xmm(ctx,ops[1]); write_xmm(ctx,ops[0],sign); return addr+size,False
    if mn in ('movd','movq'):
        xw = 4 if mn=='movd' else 8
        dest_x = ops[0][0]=='r' and isinstance(ops[0][1],tuple)
        src_x = ops[1][0]=='r' and isinstance(ops[1][1],tuple)
        if dest_x:
            if src_x:
                bs=bytes(ctx.xmm[ops[1][1][1]])[:8]
            elif ops[1][0]=='m':
                bs=mem_read(ea(ctx,ops[1]),xw)
            else:
                v=rop(1,xw)&((1<<(8*xw))-1)
                bs=v.to_bytes(xw,'little')
            arr=[0]*16
            for i,b in enumerate(bs[:16]): arr[i]=b
            ctx.xmm[ops[0][1][1]]=arr
        else:
            if src_x:
                bs=bytes(ctx.xmm[ops[1][1][1]])
                v=int.from_bytes(bs[:xw],'little')
            else:
                v=rop(1,xw)
            if ops[0][0]=='m': wop(0,v,xw)
            else: wop(0,v,ops[0][2])
        return addr+size,False
    if mn=='movss':
        if ops[0][0]=='r' and isinstance(ops[0][1],tuple):
            if ops[1][0]=='r' and isinstance(ops[1][1],tuple):
                # preserve upper? for now copy low4, zero rest? Intel MOVSS reg,reg preserves dest upper bits? actually leaves bits127:32 dest unchanged
                arr=ctx.xmm[ops[0][1][1]]; src=ctx.xmm[ops[1][1][1]]
                for i in range(4): arr[i]=src[i]
            else:
                v=rop(1,4); arr=[0]*16
                for i in range(4): arr[i]=(v>>(8*i))&0xff
                ctx.xmm[ops[0][1][1]]=arr
        else:
            bs=bytes(ctx.xmm[ops[1][1][1]]); wop(0,int.from_bytes(bs[:4],'little'),4)
        return addr+size,False
    # SSE arithmetic/logic
    simdm={'paddd':paddd,'psubd':psubd,'paddb':paddb,'paddw':paddw,'paddq':paddq,'psubq':psubq,
           'pmulld':pmulld,'pmullw':pmullw,'packusdw':packusdw,'packuswb':packuswb,
           'pand':pand,'por':por,'pxor':pxor,'pcmpeqd':pcmpeqd,'pcmpgtd':pcmpgtd,'pcmpgtq':pcmpgtq,
           'punpckhdq':punpckhdq,'punpckhbw':punpckhbw,'punpcklbw':punpcklbw,'pminud':pminud,
           'andps':and_ps,'xorps':xor_ps,'orpd':or_ps,'andpd':and_ps,'xorpd':xor_ps}
    if mn in ('punpcklqdq',):
        write_xmm(ctx,ops[0],punpcklqdq(read_xmm(ctx,ops[0]),read_xmm(ctx,ops[1]))); return addr+size,False
    if mn in ('pshufd','pshufb'):
        if mn=='pshufd':
            a=read_xmm(ctx,ops[1]); imm=ops[2][1]&0xff; res=pshufd(a,imm)
        else:
            a=read_xmm(ctx,ops[0]); b=read_xmm(ctx,ops[1]); res=pshufb(a,b)
        write_xmm(ctx,ops[0],res); return addr+size,False
    if mn in ('pslld','psrld','psllq','psrlq','psllw','psrlw'):
        a=read_xmm(ctx,ops[0]); c=ops[1]
        if c[0]=='i': n=c[1]&0xff
        else: n=rop(1,8)&0xff
        fn={'pslld':pslld,'psrld':psrld,'psllq':psllq,'psrlq':psrlq,'psllw':psllw,'psrlw':psllq if False else None}[mn]
        if mn=='psrlw':
            o=bytearray(16)
            for i in range(0,16,2): _p(o,i,2,0 if n>=16 else _u(a,i,2)>>n)
            res=bytes(o)
        else: res=fn(a,n)
        write_xmm(ctx,ops[0],res); return addr+size,False
    if mn in ('pmovzxbd','pmovzxbw','pmovzxdq','pmovzxwd','pmovsxdq'):
        a=read_xmm(ctx,ops[1]) if ops[1][0]=='r' and isinstance(ops[1][1],tuple) else (mem_read(ea(ctx,ops[1]),ops[1][5]) if ops[1][0]=='m' else b'')
        if not a: a=read_xmm(ctx,ops[1])
        fn={'pmovzxbd':pmovzxbd,'pmovzxbw':pmovzxbw,'pmovzxdq':pmovzxdq,'pmovzxwd':pmovzxwd,'pmovsxdq':pmovsxdq}[mn]
        write_xmm(ctx,ops[0],fn(a)); return addr+size,False
    if mn in simdm:
        a=read_xmm(ctx,ops[0]); b=read_xmm(ctx,ops[1]); write_xmm(ctx,ops[0],simdm[mn](a,b)); return addr+size,False
    if mn in ('pextrq','pextrd','pextrb'):
        imm=ops[2][1]&0xff; w={ 'pextrq':8,'pextrd':4,'pextrb':1}[mn]; bs=read_xmm(ctx,ops[1]); v=_u(bs,imm*w,w)
        if mn=='pextrb' and ops[0][0]=='r': wop(0,v&0xff,ops[0][2])
        else: wop(0,v,w)
        return addr+size,False
    if mn in ('pinsrw','pinsrd','pinsrb'):
        imm=ops[2][1]&0xff; w={'pinsrw':2,'pinsrd':4,'pinsrb':1}[mn]; bs=bytearray(read_xmm(ctx,ops[0])); v=rop(1,w); _p(bs,imm*w,w,v); write_xmm(ctx,ops[0],bytes(bs)); return addr+size,False
    if mn=='shufps':
        imm=ops[2][1]&0xff; a=read_xmm(ctx,ops[0]); b=read_xmm(ctx,ops[1]); o=bytearray(16)
        sel0=imm&3; sel1=(imm>>2)&3; sel2=(imm>>4)&3; sel3=(imm>>6)&3
        srcs=[a,a,b,b]; sels=[sel0,sel1,sel2,sel3]
        for i in range(4): o[i*4:i*4+4]=srcs[i][sels[i]*4:sels[i]*4+4]
        write_xmm(ctx,ops[0],bytes(o)); return addr+size,False
    if mn in ('blendvps','blendvpd'):
        a=read_xmm(ctx,ops[0]); b=read_xmm(ctx,ops[1]); m=bytes(ctx.xmm[0]); o=bytearray(16)
        if mn=='blendvps':
            for i in range(4):
                use=bool(m[i*4+3]&0x80); o[i*4:i*4+4]=(b if use else a)[i*4:i*4+4]
        else:
            for i in range(2):
                use=bool(m[i*8+7]&0x80); o[i*8:i*8+8]=(b if use else a)[i*8:i*8+8]
        write_xmm(ctx,ops[0],bytes(o)); return addr+size,False
    if mn=='movq':
        pass
    print('UNSUPPORTED',mn,[o[0] for o in ops],hex(addr)); raise RuntimeError(mn)



def run_kd_process(persistent_key, at, session_files=None, *, collect_context=True):
    """Run the lifted KD key/template derivation for a 820-byte persistent key.

    ``persistent_key`` is the raw 820-byte ``00050330`` video persistent key.
    ``at`` is the 64-bit session AT value.  ``session_files`` maps file names
    (``adi.pb``, ``fsi.pdat`` and the two session files) to bytes.  Missing files
    are treated as empty.
    """
    _load_data()
    pk = bytes(persistent_key)
    if len(pk) != 820:
        raise ValueError('video persistent key must be 820 bytes, got %d' % len(pk))
    # reset mutable VM state
    mem_pages.clear()
    block_cache.clear()
    alloc_ptr[0] = ALLOC_BASE
    once_state['retaddr'] = 0; once_state['retrsp'] = 0
    page_data.clear()
    files = dict(DEFAULT_SESSION_FILES or {})
    if session_files:
        for k, v in session_files.items():
            files[os.path.basename(k)] = bytes(v)
    VFS.reset(files)
    # TLS canary
    tls = bytearray(PAGE)
    tls[0x28:0x30] = struct.pack('<Q', 0x1122334455667788)
    mem_pages[TLS_BASE] = tls
    # input persistent key and output slot
    mem_write(PK_PTR, pk)
    mem_write(OUT_PTR, b'\x00' * 16)
    ctx = Ctx()
    for i, k in enumerate(GPR):
        ctx.r[i] = INITIAL_REGS[k]
    ctx.r[4] = SP_TOP
    ctx.r[7] = at & 0xffffffffffffffff
    ctx.r[14] = at & 0xffffffffffffffff
    ctx.wrflags(INIT_FLAGS)
    pc = HITADDR
    steps = 0
    while pc != FINAL_RET:
        if pc in LIBC_ADDR:
            pc = do_libc(ctx, pc); steps += 1; continue
        if pc == TRAMP:
            ctx.r[0] = 0
            ctx.r[4] = once_state['retrsp'] + 8
            pc = once_state['retaddr']
            continue
        blk = get_block(pc)
        for ins in blk:
            pc, term = exec_ins(ctx, ins); steps += 1
            if ctx.fault:
                raise RuntimeError('VM fault %s at %s' % (ctx.fault, hex(ins[3])))
            if term:
                break
    token = mem_u(OUT_PTR, 8)
    ksa = mem_read(KSA_BASE, KSA_LEN) if collect_context else b''
    return KdProcessResult(status=ctx.r[0], token=token, ksa_context=ksa)


def run_captured_default(*, collect_context=True):
    """Run the captured c0 fixture (used by the slow self-test / CLI)."""
    _load_data()
    # read from immutable initial pages before resetting VM state
    out = bytearray()
    addr = PK_PTR; n = 820
    while n:
        page = addr & ~0xFFF; off = addr & 0xFFF; take = min(n, PAGE - off)
        out += PAGES.get(page, b'\x00' * PAGE)[off:off + take]
        addr += take; n -= take
    return run_kd_process(bytes(out), INITIAL_REGS['rdi'], DEFAULT_SESSION_FILES,
                          collect_context=collect_context)


if __name__ == "__main__":
    import hashlib
    r = run_captured_default()
    print("status=%d token=0x%08x ksa_len=%d ksa_sha1=%s" % (
        r.status, r.token, len(r.ksa_context), hashlib.sha1(r.ksa_context).hexdigest()))
