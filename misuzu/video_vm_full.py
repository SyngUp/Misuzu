import hashlib
import threading
import os, struct, time, zlib, pickle, sys, re
from pathlib import Path
from dataclasses import dataclass
DATA=Path(os.environ.get('MISUZU_VIDEO_VM_DATA','/tmp/fullvm_data'))
PAGE=0x1000
print('loading data...', file=sys.stderr)
INSNS=pickle.loads(zlib.decompress((DATA/'insns.z').read_bytes()))
_extra=DATA/'insns_extra.z'
if _extra.exists():
    INSNS.update(pickle.loads(zlib.decompress(_extra.read_bytes())))
PAGES=pickle.loads(zlib.decompress((DATA/'pages.z').read_bytes()))
GLUE=pickle.loads((DATA/'glue.pkl').read_bytes())
STUB_NAMES=GLUE['stub_names']
print('loaded insns=%d pages=%d stubs=%d'%(len(INSNS),len(PAGES),len(STUB_NAMES)),file=sys.stderr)
mem_pages={}
page_data=PAGES
alloc_ptr=[0x620000000000]
ALLOC_BASE=0x620000000000
TLS_BASE=0x610000000000
TRAMP=0x630000000000
once_state={'retaddr':0,'retrsp':0,'count':0}
block_cache={}
_TERM={'jmp','ret','call','je','jne','jb','jbe','ja','jae','jg','jge','jl','jle','js','jns','jo','jno','jp','jnp','jrcxz','loop'}
# VFS
class VFile:
    __slots__=('data','pos','writable')
    def __init__(self,data,writable): self.data=bytearray(data); self.pos=0; self.writable=writable
class VFS:
    files={}; fds={}; next_fd=1000
    @classmethod
    def reset(cls,files=None): cls.files={os.path.basename(k):bytearray(v) for k,v in (files or {}).items()}; cls.fds={}; cls.next_fd=1000
    @classmethod
    def open(cls,path,flags):
        name=os.path.basename(path)
        if name not in cls.files: cls.files[name]=bytearray()
        writable=bool(flags & (os.O_WRONLY|os.O_RDWR))
        if flags & 0x200: cls.files[name].clear()
        fd=cls.next_fd; cls.next_fd+=1; v=VFile.__new__(VFile); v.data=cls.files[name]; v.pos=0; v.writable=writable; cls.fds[fd]=v; VFD_NAMES[fd]=name; return fd
    @classmethod
    def read(cls,fd,n):
        f=cls.fds.get(fd)
        if not f: return b''
        data=bytes(f.data[f.pos:f.pos+max(0,min(n,1<<20))]); f.pos+=len(data); return data
    @classmethod
    def write(cls,fd,data):
        f=cls.fds.get(fd)
        if not f: return 0
        if not f.writable: return 0xfffffffffffffff7
        if f.pos>len(f.data): f.data.extend(b'\0'*(f.pos-len(f.data)))
        end=f.pos+len(data)
        if end>len(f.data): f.data.extend(b'\0'*(end-len(f.data)))
        f.data[f.pos:end]=data; f.pos=end; return len(data)
    @classmethod
    def close(cls,fd): cls.fds.pop(fd,None)
    @classmethod
    def stat_fill(cls,size):
        b=bytearray(144); struct.pack_into('<Q',b,16,1); struct.pack_into('<I',b,24,0o100600); struct.pack_into('<Q',b,48,size); struct.pack_into('<Q',b,56,4096); struct.pack_into('<Q',b,64,(size+511)//512); return bytes(b)
    @classmethod
    def stat(cls,fd):
        f=cls.fds.get(fd); return cls.stat_fill(len(f.data)) if f else None
    @classmethod
    def stat_path(cls,path):
        name=os.path.basename(path)
        if name in cls.files: return cls.stat_fill(len(cls.files[name]))
        return cls.stat_fill(0)
def get_page(page):
    p=mem_pages.get(page)
    if p is None:
        p=bytearray(page_data.get(page,b'\0'*PAGE))
        if len(p)<PAGE: p.extend(b'\0'*(PAGE-len(p)))
        mem_pages[page]=p
    return p
def mem_read(addr,n):
    out=bytearray()
    while n>0:
        page=addr & ~0xFFF; off=addr & 0xFFF
        take=min(n,PAGE-off)
        out+=get_page(page)[off:off+take]
        addr+=take; n-=take
    return bytes(out)
def mem_write(addr,data):
    i=0; n=len(data)
    while i<n:
        page=(addr+i)&~0xFFF; off=(addr+i)&0xFFF
        take=min(n-i,PAGE-off)
        p=get_page(page); p[off:off+take]=data[i:i+take]
        i+=take
def mem_u(addr,n): return int.from_bytes(mem_read(addr,n),'little')
def mem_w(addr,n,v): mem_write(addr,(v & ((1<<(8*n))-1)).to_bytes(n,'little'))
def read_cstr(addr,limit=4096):
    b=bytearray()
    while len(b)<limit:
        c=mem_u(addr+len(b),1)
        if not c: break
        b.append(c)
    return bytes(b)
GPR=['rax','rcx','rdx','rbx','rsp','rbp','rsi','rdi','r8','r9','r10','r11','r12','r13','r14','r15']
subs={'al':(0,1),'cl':(1,1),'dl':(2,1),'bl':(3,1),'spl':(4,1),'bpl':(5,1),'sil':(6,1),'dil':(7,1),'ah':(0x80,1),'ch':(0x81,1),'dh':(0x82,1),'bh':(0x83,1),'ax':(0,2),'cx':(1,2),'dx':(2,2),'bx':(3,2),'sp':(4,2),'bp':(5,2),'si':(6,2),'di':(7,2),'eax':(0,4),'ecx':(1,4),'edx':(2,4),'ebx':(3,4),'esp':(4,4),'ebp':(5,4),'esi':(6,4),'edi':(7,4),'r8b':(8,1),'r9b':(9,1),'r10b':(10,1),'r11b':(11,1),'r12b':(12,1),'r13b':(13,1),'r14b':(14,1),'r15b':(15,1),'r8w':(8,2),'r9w':(9,2),'r10w':(10,2),'r11w':(11,2),'r12w':(12,2),'r13w':(13,2),'r14w':(14,2),'r15w':(15,2),'r8d':(8,4),'r9d':(9,4),'r10d':(10,4),'r11d':(11,4),'r12d':(12,4),'r13d':(13,4),'r14d':(14,4),'r15d':(15,4)}
def res_reg(nm):
    if nm in subs: return subs[nm][0]
    if nm in GPR: return GPR.index(nm)
    if nm.startswith('xmm'): return ('xmm',int(nm[3:]))
    raise KeyError('reg '+nm)
FALLBACK_INSNS={}
try:
    import capstone as _cs_mod
    _cs=_cs_mod.Cs(_cs_mod.CS_ARCH_X86,_cs_mod.CS_MODE_64); _cs.detail=True
except Exception: _cs=None
def _decode_fallback(pc):
    if _cs is None: raise KeyError('no insn %x'%pc)
    bs=mem_read(pc,15); ins=next(_cs.disasm(bs,pc,1)); ops=[]
    for o in ins.operands:
        if o.type==_cs_mod.x86.X86_OP_REG: ops.append(('r',res_reg(ins.reg_name(o.reg)),o.size))
        elif o.type==_cs_mod.x86.X86_OP_IMM: ops.append(('i',o.imm,o.size))
        elif o.type==_cs_mod.x86.X86_OP_MEM:
            base=ins.reg_name(o.mem.base) if o.mem.base else None; index=ins.reg_name(o.mem.index) if o.mem.index else None; seg=ins.reg_name(o.mem.segment) if o.mem.segment else None
            if base=='rip': ops.append(('m',('abs',(ins.address+ins.size+o.mem.disp)&0xffffffffffffffff),None,1,0,o.size,seg))
            else: ops.append(('m',base,index,o.mem.scale,o.mem.disp,o.size,seg))
        else: raise RuntimeError('optype')
    rec=(ins.mnemonic,ops,ins.size); INSNS[pc]=rec; FALLBACK_INSNS[pc]=rec; return rec
def decode_block(addr):
    out=[]; pc=addr
    while True:
        rec=INSNS.get(pc)
        if rec is None: rec=_decode_fallback(pc)
        mn,ops,size=rec
        out.append((mn,ops,size,pc)); pc+=size
        if mn in _TERM: break
        if len(out)>100000: raise RuntimeError('block too long at %x'%addr)
    return out
def get_block(addr):
    b=block_cache.get(addr)
    if b is None:
        b=decode_block(addr); block_cache[addr]=b
    return b
LIBC_ADDR={}
STUBS={}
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
def psubb(a,b): return bytes((x-y)&0xff for x,y in zip(a,b))
def psubw(a,b):
    o=bytearray(16)
    for i in range(0,16,2): _p(o,i,2,(_u(a,i,2)-_u(b,i,2))&0xffff)
    return bytes(o)
def pmuludq(a,b):
    o=bytearray(16)
    for i in (0,2): _p(o,i*4,8,_u(a,i*4,4)*_u(b,i*4,4))
    return bytes(o)
def pcmpeqb(a,b): return bytes(0xff if x==y else 0 for x,y in zip(a,b))
def pmovmskb(a):
    v=0
    for i in range(16):
        if a[i]&0x80: v|=1<<i
    return v
def pmovsxbd(a):
    o=bytearray(16)
    for i in range(4):
        v=a[i]; v=v-256 if v&0x80 else v; _p(o,i*4,4,v)
    return bytes(o)
def pmovsxbw(a):
    o=bytearray(16)
    for i in range(8):
        v=a[i]; v=v-256 if v&0x80 else v; _p(o,i*2,2,v)
    return bytes(o)
def pmovsxwd(a):
    o=bytearray(16)
    for i in range(4):
        v=_u(a,i*2,2); v=v-65536 if v&0x8000 else v; _p(o,i*4,4,v)
    return bytes(o)
def pmovsxdq(a):
    o=bytearray(16)
    for i in range(2):
        v=_u(a,i*4,4); v=v-(1<<32) if v&(1<<31) else v; _p(o,i*8,8,v)
    return bytes(o)
def pmovzxbq(a):
    o=bytearray(16)
    for i in range(2): _p(o,i*8,8,a[i])
    return bytes(o)
def pblendvb(a,b,mask): return bytes((b[i] if mask[i]&0x80 else a[i]) for i in range(16))
def pslldq(a,n):
    n=min(n,16); return b'\0'*n+a[:16-n]
def psrldq(a,n):
    n=min(n,16); return a[n:]+b'\0'*n
def palignr(a,b,n):
    data=b+a; n=min(n,32); return data[n:n+16].ljust(16,b'\0')[:16]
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
def pandn(a,b): return bytes((~x)&y for x,y in zip(a,b))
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
    if mn.startswith('lock '):
        mn=mn[5:]
    if mn in ('rep stosb','rep stosq','rep stosd','rep stosw'):
        w={'rep stosb':1,'rep stosw':2,'rep stosd':4,'rep stosq':8}[mn]
        val=ctx.g(0,w); ptr=ctx.r[7]; cnt=ctx.r[1]; delta=w*(-1 if ctx.df else 1)
        for _ in range(cnt): mem_w(ptr,w,val); ptr=(ptr+delta)&0xffffffffffffffff
        ctx.r[7]=ptr; ctx.r[1]=0; return addr+size,False
    if mn in ('repe cmpsb','repne cmpsb','rep cmpsb'):
        a=ctx.r[7]; b=ctx.r[6]; cnt=ctx.r[1]; delta=-1 if ctx.df else 1
        want_eq=mn.startswith('repe') or mn.startswith('repz')
        while cnt>0:
            x=mem_u(a,1); y=mem_u(b,1); cnt-=1; a=(a+delta)&0xffffffffffffffff; b=(b+delta)&0xffffffffffffffff
            ctx.alu_sub(1,x,y)
            if (want_eq and x!=y) or ((not want_eq) and x==y): break
        ctx.r[7]=a; ctx.r[6]=b; ctx.r[1]=cnt; return addr+size,False
    if mn in ('repz ret','rep ret'): mn='ret'
    # helpers
    def rop(i,w=None): return read_op(ctx,ops[i],w)
    def wop(i,v,w=None): write_op(ctx,ops[i],v,w)
    if mn=='stmxcsr':
        wop(0,0x1f80,4); return addr+size,False
    if mn=='ldmxcsr':
        return addr+size,False
    if mn in ('fnstcw','fnstsw'):
        wop(0,0x37f,2); return addr+size,False
    if mn in ('fldcw','fwait','fninit','emms'):
        return addr+size,False
    if mn in ('nop','endbr64','vzeroupper','mfence','lfence','sfence','pause','prefetcht0','prefetcht1','prefetchnta'): return addr+size,False
    if mn=='cpuid':
        ctx.s(0,4,1); ctx.s(3,4,0x756e6547); ctx.s(2,4,0x49656e69); ctx.s(1,4,0x6c65746e); return addr+size,False
    if mn=='popcnt':
        w=ops[0][2]; v=rop(1,w)&((1<<(8*w))-1); res=v.bit_count(); ctx.zf=(res==0); wop(0,res,w); return addr+size,False
    if mn in ('tzcnt','bsf','bsr'):
        w=ops[0][2]; v=rop(1,w); mask=(1<<(8*w))-1; v&=mask
        if v==0: ctx.cf=True; ctx.zf=True; res=w*8 if mn!='bsr' else 0
        else:
            ctx.cf=False; ctx.zf=False
            res=(v&-v).bit_length()-1 if mn!='bsr' else v.bit_length()-1
        wop(0,res,w); return addr+size,False
    if mn=='cqo':
        ctx.r[2]=0xffffffffffffffff if ctx.r[0]&(1<<63) else 0; return addr+size,False
    if mn in ('ucomisd','ucomiss','comisd','comiss'):
        w=8 if 'sd' in mn else 4
        import struct as _st
        a=read_xmm(ctx,ops[0]); b=read_xmm(ctx,ops[1])
        fa=_st.unpack('<d',a[:8])[0] if w==8 else _st.unpack('<f',a[:4])[0]
        fb=_st.unpack('<d',b[:8])[0] if w==8 else _st.unpack('<f',b[:4])[0]
        if fa!=fa or fb!=fb: ctx.zf=ctx.pf=ctx.cf=True
        elif fa<fb: ctx.zf=ctx.pf=False; ctx.cf=True
        elif fa>fb: ctx.zf=ctx.cf=ctx.pf=False
        else: ctx.zf=True; ctx.pf=ctx.cf=False
        ctx.of=ctx.sf=ctx.af=False; return addr+size,False
    if mn in ('cmpeqsd','cmpltsd','cmplesd','cmpneqsd','cmpnltsd','cmpnlesd','cmpeqss','cmpltss','cmplesss','cmpneqss','cmpnltss','cmpnlesss'):
        import struct as _st
        isd=mn.endswith('sd'); w=8 if isd else 4
        a=read_xmm(ctx,ops[0]); b=read_xmm(ctx,ops[1])
        fa=_st.unpack('<d',a[:8])[0] if isd else _st.unpack('<f',a[:4])[0]
        fb=_st.unpack('<d',b[:8])[0] if isd else _st.unpack('<f',b[:4])[0]
        unordered=(fa!=fa or fb!=fb)
        if unordered: res=False
        elif mn.startswith('cmpeq'): res=(fa==fb)
        elif mn.startswith('cmplt'): res=(fa<fb)
        elif mn.startswith('cmple'): res=(fa<=fb)
        elif mn.startswith('cmpneq'): res=(fa!=fb)
        elif mn.startswith('cmpnlt'): res=not (fa<fb)
        else: res=not (fa<=fb)
        bs=(b'\xff'*w if res else b'\0'*w)+bytes(ctx.xmm[ops[0][1][1]][w:])
        ctx.xmm[ops[0][1][1]]=list(bs[:16].ljust(16,b'\0'))
        return addr+size,False
    if mn in ('addss','subss','mulss','divss'):
        import struct as _st
        a=read_xmm(ctx,ops[0]); b=read_xmm(ctx,ops[1]); fa=_st.unpack('<f',a[:4])[0]; fb=_st.unpack('<f',b[:4])[0]
        r={'addss':fa+fb,'subss':fa-fb,'mulss':fa*fb,'divss':fa/fb}[mn]; arr=ctx.xmm[ops[0][1][1]]
        bs=_st.pack('<f',r)
        for i in range(4): arr[i]=bs[i]
        return addr+size,False
    if mn in ('roundss','roundsd'):
        import struct as _st, math
        w=4 if mn=='roundss' else 8; a=read_xmm(ctx,ops[1]); imm=ops[2][1]&3
        fa=_st.unpack('<f',a[:4])[0] if w==4 else _st.unpack('<d',a[:8])[0]
        if imm==0: r=round(fa)
        elif imm==1: r=math.floor(fa)
        elif imm==2: r=math.ceil(fa)
        else: r=math.trunc(fa)
        bs=_st.pack('<f' if w==4 else '<d',float(r)); arr=ctx.xmm[ops[0][1][1]]
        for i in range(w): arr[i]=bs[i]
        return addr+size,False
    if mn in ('sqrtss','sqrtsd'):
        import struct as _st, math
        w=4 if mn=='sqrtss' else 8; a=read_xmm(ctx,ops[1])
        fa=_st.unpack('<f',a[:4])[0] if w==4 else _st.unpack('<d',a[:8])[0]
        bs=_st.pack('<f' if w==4 else '<d',math.sqrt(fa)); arr=ctx.xmm[ops[0][1][1]]
        for i in range(w): arr[i]=bs[i]
        return addr+size,False
    if mn in ('addss','subss','mulss','divss'):
        import struct as _st
        a=read_xmm(ctx,ops[0]); b=read_xmm(ctx,ops[1]); fa=_st.unpack('<f',a[:4])[0]; fb=_st.unpack('<f',b[:4])[0]
        r={'addss':fa+fb,'subss':fa-fb,'mulss':fa*fb,'divss':fa/fb}[mn]; arr=ctx.xmm[ops[0][1][1]]
        bs=_st.pack('<f',r)
        for i in range(4): arr[i]=bs[i]
        return addr+size,False
    if mn in ('addsd','subsd','mulsd','divsd'):
        import struct as _st
        a=read_xmm(ctx,ops[0]); b=read_xmm(ctx,ops[1]); fa=_st.unpack('<d',a[:8])[0]; fb=_st.unpack('<d',b[:8])[0]
        r={'addsd':fa+fb,'subsd':fa-fb,'mulsd':fa*fb,'divsd':fa/fb}[mn]; arr=ctx.xmm[ops[0][1][1]]
        bs=_st.pack('<d',r)
        for i in range(8): arr[i]=bs[i]
        return addr+size,False
    if mn=='cvtsi2ss':
        sw=ops[1][2] if ops[1][0]!='m' else ops[1][5]; v=rop(1,sw); sv=ctx.sext(v,sw)
        import struct as _st; bs=_st.pack('<f',float(sv)); arr=ctx.xmm[ops[0][1][1]]
        for i in range(4): arr[i]=bs[i]
        return addr+size,False
    if mn in ('cvttsd2si','cvtsd2si','cvttsd2si64','cvtss2si') or mn in ('cvttss2si',):
        import struct as _st, math
        if 'sd' in mn:
            bs=read_xmm(ctx,ops[1]) if ops[1][0]=='r' and isinstance(ops[1][1],tuple) else mem_read(ea(ctx,ops[1]),8)
            f=_st.unpack('<d',bs[:8])[0]
        else:
            bs=read_xmm(ctx,ops[1]) if ops[1][0]=='r' and isinstance(ops[1][1],tuple) else mem_read(ea(ctx,ops[1]),4)
            f=_st.unpack('<f',bs[:4])[0]
        w=ops[0][2]; iv=int(f) if math.isfinite(f) else -(1<<(w*8-1)); wop(0,iv,w); return addr+size,False
    if mn in ('cvttss2si','cvtss2si'):
        import struct as _st; bs=read_xmm(ctx,ops[1]); f=_st.unpack('<f',bs[:4])[0]
        w=ops[0][2]; wop(0,int(f),w); return addr+size,False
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
    if mn=='xadd':
        w=ops[0][2] if ops[0][0]!='m' else ops[0][5]
        a=rop(0,w); b=rop(1,w); res=ctx.alu_add(w,a,b); wop(0,res,w); wop(1,a,w); return addr+size,False
    if mn=='cmpxchg':
        w=ops[0][2] if ops[0][0]!='m' else ops[0][5]
        a=rop(0,w); src=rop(1,w); acc=ctx.g(0,w)
        if acc==a: ctx.zf=True; wop(0,src,w)
        else: ctx.zf=False; ctx.s(0,w,a)
        return addr+size,False
    if mn=='xchg':
        w=ops[0][2] if ops[0][0]!='m' else ops[0][5]
        a=rop(0,w); b=rop(1,w); wop(0,b,w); wop(1,a,w); return addr+size,False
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
    if mn in ('bt','bts','btr','btc'):
        dw=ops[0][2] if ops[0][0]!='m' else ops[0][5]
        idx=rop(1,8); bit=idx&(dw*8-1); a=rop(0,dw); ctx.cf=bool((a>>bit)&1)
        if mn!='bt':
            mask=1<<bit
            if mn=='bts': v=a|mask
            elif mn=='btr': v=a&~mask
            else: v=a^mask
            wop(0,v,dw)
        return addr+size,False
    if mn=='inc':
        w=ops[0][2] if ops[0][0]!='m' else ops[0][5]; wop(0,ctx.alu_inc(w,rop(0,w)),w); return addr+size,False
    if mn=='dec':
        w=ops[0][2] if ops[0][0]!='m' else ops[0][5]; wop(0,ctx.alu_dec(w,rop(0,w)),w); return addr+size,False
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
                if bits==64:
                    div=((ctx.sext(hi,8)<<64)|(lo&((1<<64)-1)))
                else:
                    div=((ctx.sext(hi,w)<<bits)|(lo&mask))
                dd=ctx.sext(d,w)
                q=abs(div)//abs(dd)
                if (div<0) != (dd<0): q=-q
                r=div-q*dd
                qmin=-(1<<(bits-1)); qmax=(1<<(bits-1))-1
                if q<qmin or q>qmax: ctx.fault='divoverflow'; return addr+size,False
                q&=mask; r&=mask
            ctx.s(0,w,q); ctx.s(2,w,r)
        return addr+size,False
    if mn=='bswap':
        w=ops[0][2] if ops[0][0]!='m' else ops[0][5]; v=rop(0,w); wop(0,int.from_bytes(v.to_bytes(w,'little'),'big'),w); return addr+size,False
    if mn=='cdq':
        ctx.r[2]=0xffffffff if (ctx.r[0]&0x80000000) else 0; return addr+size,False
    if mn=='cwde':
        ctx.r[0]=ctx.sext(ctx.r[0]&0xffff,2)&0xffffffff; return addr+size,False
    if mn=='cdq':
        ctx.r[2]=0xffffffff if (ctx.r[0]&0x80000000) else 0; return addr+size,False
    if mn=='cwde':
        ctx.r[0]=ctx.sext(ctx.r[0]&0xffff,2)&0xffffffff; return addr+size,False
    if mn=='cdqe':
        ctx.r[0]=ctx.sext(ctx.r[0]&0xffffffff,4)&0xffffffffffffffff; return addr+size,False
    # SSE moves
    if mn in ('movdqa','movdqu','movaps','movups','movapd','movupd'):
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
    if mn=='movsd':
        if ops[0][0]=='r' and isinstance(ops[0][1],tuple):
            if ops[1][0]=='r' and isinstance(ops[1][1],tuple):
                arr=ctx.xmm[ops[0][1][1]]; src=ctx.xmm[ops[1][1][1]]
                for i in range(8): arr[i]=src[i]
            else:
                v=rop(1,8); arr=[0]*16
                for i in range(8): arr[i]=(v>>(8*i))&0xff
                ctx.xmm[ops[0][1][1]]=arr
        else:
            bs=bytes(ctx.xmm[ops[1][1][1]]); wop(0,int.from_bytes(bs[:8],'little'),8)
        return addr+size,False
    if mn=='cvtsi2sd':
        sw=ops[1][2] if ops[1][0]!='m' else ops[1][5]; v=rop(1,sw); sv=ctx.sext(v,sw)
        import struct as _st; bs=_st.pack('<d',float(sv)); arr=ctx.xmm[ops[0][1][1]]
        for i in range(8): arr[i]=bs[i]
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
    simdm={'paddd':paddd,'psubd':psubd,'paddb':paddb,'psubb':psubb,'psubw':psubw,'pmuludq':pmuludq,'pcmpeqb':pcmpeqb,'paddw':paddw,'paddq':paddq,'psubq':psubq,
           'pmulld':pmulld,'pmullw':pmullw,'packusdw':packusdw,'packuswb':packuswb,
           'pand':pand,'pandn':pandn,'por':por,'pxor':pxor,'pcmpeqd':pcmpeqd,'pcmpgtd':pcmpgtd,'pcmpgtq':pcmpgtq,
           'punpckhdq':punpckhdq,'punpckhbw':punpckhbw,'punpcklbw':punpcklbw,'pminud':pminud,
           'andps':and_ps,'xorps':xor_ps,'orpd':or_ps,'andpd':and_ps,'xorpd':xor_ps}
    if mn=='pblendvb':
        write_xmm(ctx,ops[0],pblendvb(read_xmm(ctx,ops[0]),read_xmm(ctx,ops[1]),bytes(ctx.xmm[0]))); return addr+size,False
    if mn=='pslldq':
        write_xmm(ctx,ops[0],pslldq(read_xmm(ctx,ops[0]),ops[1][1]&0xff)); return addr+size,False
    if mn=='psrldq':
        write_xmm(ctx,ops[0],psrldq(read_xmm(ctx,ops[0]),ops[1][1]&0xff)); return addr+size,False
    if mn=='palignr':
        write_xmm(ctx,ops[0],palignr(read_xmm(ctx,ops[0]),read_xmm(ctx,ops[1]),ops[2][1]&0xff)); return addr+size,False
    if mn in ('punpcklqdq',):
        write_xmm(ctx,ops[0],punpcklqdq(read_xmm(ctx,ops[0]),read_xmm(ctx,ops[1]))); return addr+size,False
    if mn in ('pshufd','pshufb'):
        if mn=='pshufd':
            a=read_xmm(ctx,ops[1]); imm=ops[2][1]&0xff; res=pshufd(a,imm)
        else:
            a=read_xmm(ctx,ops[0]); b=read_xmm(ctx,ops[1]); res=pshufb(a,b)
        write_xmm(ctx,ops[0],res); return addr+size,False
    if mn in ('pslld','psrld','psrad','psllq','psrlq','psllw','psrlw','psraw'):
        a=read_xmm(ctx,ops[0]); c=ops[1]
        if c[0]=='i': n=c[1]&0xff
        else: n=rop(1,8)&0xff
        if mn=='psrlw':
            o=bytearray(16)
            for i in range(0,16,2): _p(o,i,2,0 if n>=16 else _u(a,i,2)>>n)
            res=bytes(o)
        elif mn=='psraw':
            o=bytearray(16)
            for i in range(0,16,2):
                v=_u(a,i,2); v=v-65536 if v&0x8000 else v; _p(o,i,2,v>>min(n,15))
            res=bytes(o)
        elif mn=='psrad':
            o=bytearray(16)
            for i in range(0,16,4):
                v=_u(a,i,4); v=v-(1<<32) if v&0x80000000 else v; _p(o,i,4,v>>min(n,31))
            res=bytes(o)
        else:
            fn={'pslld':pslld,'psrld':psrld,'psllq':psllq,'psrlq':psrlq,'psllw':psllw}[mn]
            res=fn(a,n)
        write_xmm(ctx,ops[0],res); return addr+size,False
    if mn in ('pmovzxbd','pmovzxbw','pmovzxdq','pmovzxwd','pmovsxdq','pmovzxbq','pmovsxbd','pmovsxbw','pmovsxwd'):
        a=read_xmm(ctx,ops[1]) if ops[1][0]=='r' and isinstance(ops[1][1],tuple) else (mem_read(ea(ctx,ops[1]),ops[1][5]) if ops[1][0]=='m' else b'')
        if not a: a=read_xmm(ctx,ops[1])
        fn={'pmovzxbd':pmovzxbd,'pmovzxbw':pmovzxbw,'pmovzxdq':pmovzxdq,'pmovzxwd':pmovzxwd,'pmovsxdq':pmovsxdq,'pmovzxbq':pmovzxbq,'pmovsxbd':pmovsxbd,'pmovsxbw':pmovsxbw,'pmovsxwd':pmovsxwd,'pmovsxdq':pmovsxdq}[mn]
        write_xmm(ctx,ops[0],fn(a)); return addr+size,False
    if mn in simdm:
        a=read_xmm(ctx,ops[0]); b=read_xmm(ctx,ops[1]); write_xmm(ctx,ops[0],simdm[mn](a,b)); return addr+size,False
    if mn=='pmovmskb':
        a=read_xmm(ctx,ops[1]); wop(0,pmovmskb(a),4); return addr+size,False
    if mn=='pextrw':
        imm=ops[2][1]&0xff; bs=read_xmm(ctx,ops[1]); v=_u(bs,(imm%8)*2,2)
        wop(0,v,2 if ops[0][0]=='m' else ops[0][2]); return addr+size,False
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



import hashlib
import threading

def patch_base():
    for slot,tgt in GLUE['patches'].items():
        try: mem_w(slot,8,tgt)
        except Exception as e: print('patch fail',hex(slot),e)
patch_base()

def ret_val(ctx,v=0):
    rsp=ctx.r[4]; ra=r=mem_u(rsp,8); ctx.r[4]=(rsp+8)&0xffffffffffffffff; ctx.r[0]=v&0xffffffffffffffff; return ra

# ---------------- stubs ----------------
STACK_STR={"used":0}
VFD_NAMES={}
HOST_FP={}
HOST_FP_NEXT=[1]
MMAP_NEXT=[0x730000000000]
MMAPS={}
CURL_STATE={}
VM_LOCK=threading.Lock()
SCHED_COND=threading.Condition()
COND_WAITERS={}
CURRENT=threading.local()
_NEXT_TID=[1]
CURL_UNKNOWN_OPTS={}
DRV_STATE={}
MPBASE=[0]
HTTP_SETUP={'this':0,'hooked':False}
FAKE={}

HASH_STATES={}
STRTOK_STATE={'p':0}
CALLBACK_SENTINEL=0x640000001000
CALLBACK_STACK=[]
def invoke_cb(ctx,func,arg0=0,arg1=0,arg2=0):
    orig_ret=mem_u(ctx.r[4],8); orig_rsp=ctx.r[4]
    sp=ctx.r[4]-8
    mem_w(sp,8,CALLBACK_SENTINEL)
    ctx.r[4]=sp; ctx.r[7]=arg0; ctx.r[6]=arg1; ctx.r[2]=arg2
    CALLBACK_STACK.append((orig_ret,orig_rsp))
    return func
def stub_malloc(n):
    n=(n+15)&~15
    if n<16: n=16
    p=alloc_ptr[0]; alloc_ptr[0]+=n; return p

from collections import deque
RECENT=deque(maxlen=80)
def HTTP_HANDLER(url,method,headers,body):
    import urllib.request, gzip
    if (os.environ.get('MISUZU_FPS_INJECT','0')=='1') and ('/music/fps' in url or 'fps' in url):
        rp=Path(os.environ.get('MISUZU_FPS_REPLY','/tmp/fps_c0_reply.json'))
        data=rp.read_bytes() if rp.exists() else b'{"status":-1004}'
        print('INJECT_FPS',url,len(body),'->',len(data),file=sys.stderr)
        return 200,[('Content-Type','application/json'),('Content-Length',str(len(data)))],data
    print('HTTP_REAL',method,url,'hdrs',len(headers),'body',len(body),file=sys.stderr)
    if 'fps' in url and not any(h.lower().startswith('cookie:') for h in headers):
        try:
            import sqlite3, urllib.parse
            host=urllib.parse.urlparse(url).hostname or ''
            cp=Path(os.environ.get('MISUZU_VIDEO_VM_SESSION','/tmp/vminput'))/'mpl_db'/'cookies.sqlitedb'
            con=sqlite3.connect(str(cp)); cs=[]
            for dom,name,val in con.execute('select domain,name,value from cookies'):
                if host.endswith(dom.lstrip('.')) or dom.lstrip('.') in host: cs.append(f'{name}={val}')
            con.close()
            if cs: headers=list(headers)+['Cookie: '+'; '.join(cs)]
            low={h.split(':',1)[0].strip().lower() for h in headers if ':' in h}
            extra=[('X-Apple-Store-Front','143462-1,31 t:music31'),
                   ('X-Apple-AMD-M','Huoze0itqIi3mpAgAud8a8CYcaPbq8nMo/N2Oo162oeRryCmZOxKhWKcXIiVvte97xanvVYFVXslkv8E'),
                   ('X-Apple-AMD','AAAABAAAABBqH4uqPD3j6V+fN5/raRMN')]
            for k,v in extra:
                if k.lower() not in low: headers.append(f'{k}: {v}')
            print('HTTP_HEADERS',headers,file=sys.stderr)
        except Exception as e: print('COOKIE_ERR',e,file=sys.stderr)
    hmap={}
    for hl in headers:
        if ':' in hl:
            k,v=hl.split(':',1); k=k.strip(); v=v.strip()
            if v: hmap[k]=v
    req=urllib.request.Request(url,data=(body if method in ('POST','PUT','PATCH') else None),headers=hmap,method=method)
    print('URLLIB_HDRS',list(req.header_items()),file=sys.stderr)
    try:
        with urllib.request.urlopen(req,timeout=30) as resp:
            data=resp.read()
            ce=resp.headers.get('Content-Encoding','')
            if ce=='gzip': data=gzip.decompress(data)
            return resp.status,list(resp.headers.items()),data
    except urllib.error.HTTPError as e:
        data=e.read()
        return e.code,list(e.headers.items()),data
    except Exception as e:
        print('HTTP_ERR',url,e,file=sys.stderr); return 0,[],b''
STUB_COUNTS={}
def save_state(ctx,pc,path='/tmp/vm_state.pkl'):
    try:
        data={'pc':pc,'ctx':ctx,'pages':{k:bytes(v) for k,v in mem_pages.items()},'alloc':alloc_ptr[0],'tls':bytes(mem_pages.get(TLS_BASE,b'')),'vfs_files':{k:bytes(v) for k,v in VFS.files.items()},'vfs_fds':VFS.fds,'drv':DRV_STATE,'curl':CURL_STATE,'stub_counts':{}}
        import pickle,zlib
        Path(path).write_bytes(zlib.compress(pickle.dumps(data,protocol=4),1))
        print('SAVED STATE',path,hex(pc),len(mem_pages),file=sys.stderr)
    except Exception as e:
        print('save state err',e,file=sys.stderr)
NAME_TO_ADDR=GLUE.get('name_to_addr',{})
EXEC_RANGES=GLUE.get('exec_ranges',[])
STUB_BY_NAME={v:k for k,v in STUB_NAMES.items()}
_DYN_STUB_NEXT=[0x710000000000]
def ensure_stub(name):
    if name in STUB_BY_NAME: return STUB_BY_NAME[name]
    a=_DYN_STUB_NEXT[0]; _DYN_STUB_NEXT[0]+=0x20
    STUB_NAMES[a]=name; STUB_BY_NAME[name]=a; return a
def resolve_sym(name):
    val=NAME_TO_ADDR.get(name,0)
    if not val: return 0
    if any(lo<=val<hi for lo,hi in EXEC_RANGES):
        return val
    return ensure_stub(name)

def _cond_key(addr): return addr
def vm_block_on(key, timeout=None):
    ev=[False]
    with SCHED_COND:
        COND_WAITERS.setdefault(key,[]).append(ev)
        try:
            VM_LOCK.release()
        except RuntimeError:
            pass
        end=None if timeout is None else time.time()+timeout
        while not ev[0]:
            if end is None:
                SCHED_COND.wait()
            else:
                rem=end-time.time()
                if rem<=0: break
                SCHED_COND.wait(rem)
        try:
            COND_WAITERS[key].remove(ev)
            if not COND_WAITERS[key]: COND_WAITERS.pop(key,None)
        except Exception: pass
        VM_LOCK.acquire()
    return ev[0]
def vm_cond_signal(key, all_=False):
    with SCHED_COND:
        ws=COND_WAITERS.get(key)
        if ws:
            if all_:
                for e in ws: e[0]=True
            else:
                ws[0][0]=True
            SCHED_COND.notify_all()
def thread_sleep_yield(key, timeout=None): return vm_block_on(key,timeout)
def vm_thread_entry(start_pc, arg, tid):
    VM_LOCK.acquire()
    try:
        ctx=Ctx()
        sp=0x6c0000000000 + tid*0x100000 + 0x80000
        sp=(sp-8)&~0xf; sp+=8
        ctx.r[4]=sp
        mem_w(sp,8,0x641000000001)
        ctx.r[7]=arg
        CURRENT.ctx=ctx
        pc=start_pc; steps=0
        while pc!=0x641000000001:
            if pc in EXTRA_NAMES: pc=dispatch_extra(ctx,pc); steps+=1; continue
            if pc in STUB_NAMES: pc=dispatch_stub(ctx,pc); steps+=1; continue
            if pc==CALLBACK_SENTINEL:
                orig_ret,orig_rsp=CALLBACK_STACK.pop(); ctx.r[4]=orig_rsp+8; ctx.r[0]=0; pc=orig_ret; continue
            if pc==TRAMP:
                ctx.r[0]=0; ctx.r[4]=once_state['retrsp']+8; pc=once_state['retaddr']; continue
            if pc not in INSNS and _cs is None: break
            blk=get_block(pc)
            for ins in blk:
                pc,term=exec_ins(ctx,ins); steps+=1
                if term: break
    except Exception as e:
        print('THREAD_ERR',tid,e,file=sys.stderr)
    finally:
        try: VM_LOCK.release()
        except Exception: pass

def dispatch_extra(ctx,pc):
    name=EXTRA_NAMES[pc]
    if name=='hybris_init_libs':
        return ret_val(ctx,0)
    if name=='embedded_dlsym_in':
        nm=read_cstr(ctx.r[6]).decode('utf-8','replace').split('@')[0]
        # print('dlsym_in',nm,file=sys.stderr)
        val=resolve_sym(nm)
        if not val: print('DLSYM_MISS',nm,file=sys.stderr)
        return ret_val(ctx,val)
    if name=='android_log_print':
        try:
            tag=read_cstr(ctx.r[6],128); fmt=read_cstr(ctx.r[2],512)
            print('ALOG',tag,fmt,[hex(ctx.r[i]) for i in (1,8,9)],file=sys.stderr)
        except Exception: pass
        return ret_val(ctx,0)
    if name in ('android_log_write','_resolv_set_nameservers_for_net'):
        return ret_val(ctx,0)
    if name in ('sem_wait',):
        return ret_val(ctx,1)
    if name in ('sem_signal',):
        return ret_val(ctx,0)
    if name=='li197_log':
        print('VM_LI197 args',[hex(ctx.r[i]) for i in (7,6,2,1,8,9)],file=sys.stderr)
        EXTRA_NAMES.pop(pc,None); return pc
    if name=='http_start_sync':
        return MPBASE[0]+0xe0960
    if name=='url_error_zero':
        p=stub_malloc(16); mem_write(p,b'\x00'*16); return ret_val(ctx,p)
    if name=='url_response_fake':
        jp=None
        if os.environ.get('MISUZU_FPS_INJECT','0')=='1':
            jp=Path(os.environ.get('MISUZU_FPS_REPLY','/tmp/fps_c0_reply.json')).read_bytes()
        else:
            cands=[(k,v) for k,v in CURL_STATE.items() if v.get('url')]
            if cands:
                st=max(cands,key=lambda kv:kv[0])[1]
                url=st['url'].decode('utf-8','replace')
                hdrs=[]; node=st.get('headers',0)
                for _ in range(1000):
                    if not node: break
                    hdrs.append(read_cstr(mem_u(node,8),8192).decode('latin1')); node=mem_u(node+8,8)
                method='POST' if st.get('post') else 'GET'
                b=b''; pf=st.get('postfields',0); sz=st.get('postfieldsize',0)
                if pf and sz: b=mem_read(pf,sz)
                if 'music/fps' in url: Path('/tmp/vm_fps_req.bin').write_bytes(b)
                stt,rh,rb=HTTP_HANDLER(url,method,hdrs,b)
                print('LIVE_HTTP',url,stt,len(rb),rb[:80],file=sys.stderr)
                if rb: jp=rb
        if jp is None: jp=Path(os.environ.get('MISUZU_FPS_REPLY','/tmp/fps_c0_reply.json')).read_bytes()
        FAKE.clear()
        FAKE['json_ptr']=stub_malloc(len(jp)); mem_write(FAKE['json_ptr'],jp); FAKE['json_len']=len(jp)
        fo=stub_malloc(0x40); mem_write(fo,b'\x00'*0x40)
        fd=stub_malloc(0x30); mem_write(fd,b'\x00'*0x30); mem_w(fd+8,8,len(jp)); mem_w(fd+0x18,8,FAKE['json_ptr'])
        fh=stub_malloc(0x40); mem_write(fh,b'\x00'*0x40); mem_w(fh+0x30,8,fd)
        rs=stub_malloc(16); mem_w(rs,8,fo); mem_w(rs+8,8,0)
        us=stub_malloc(16); mem_w(us,8,fh); mem_w(us+8,8,0)
        FAKE.update({'resp_sp':rs,'under_sp':us,'active':True})
        print('FAKE_URLRESP',hex(rs),hex(us),len(jp),file=sys.stderr)
        return ret_val(ctx,FAKE['resp_sp'])
    if name=='underlying_fake':
        return ret_val(ctx,FAKE['under_sp'])
    if name=='data_bytes_fake':
        if FAKE.get('active'): return ret_val(ctx,FAKE['json_ptr'])
        EXTRA_NAMES.pop(pc,None); return pc
    if name=='data_length_fake':
        if FAKE.get('active'):
            FAKE['length_hits']=FAKE.get('length_hits',0)+1
            if FAKE['length_hits']>=1:
                FAKE['active']=False
                EXTRA_NAMES.pop(next(k for k,v in list(EXTRA_NAMES.items()) if v=='data_bytes_fake'),None)
                EXTRA_NAMES.pop(pc,None)
            return ret_val(ctx,FAKE['json_len'])
        EXTRA_NAMES.pop(pc,None); return pc
    if name=='http_setup_entry':
        if not HTTP_SETUP['hooked']:
            HTTP_SETUP['this']=ctx.r[7]; HTTP_SETUP['hooked']=True
            ret=mem_u(ctx.r[4],8); EXTRA_NAMES[ret]='http_setup_done'
            print('HTTP_SETUP_ENTRY this=',hex(ctx.r[7]),'ret=',hex(ret),file=sys.stderr)
            EXTRA_NAMES.pop(pc,None)
        return pc
    if name=='http_setup_done':
        try:
            print('HTTP_SETUP_DONE calling perform this=',hex(HTTP_SETUP['this']),file=sys.stderr)
            nested_call(ctx,MPBASE[0]+0xfcca0,[HTTP_SETUP['this']])
        except Exception as e: print('HTTP_SETUP_DONE err',e,file=sys.stderr)
        EXTRA_NAMES.pop(pc,None)
        return pc
    if name in ('cache_init','accountstore_init'):
        return ret_val(ctx,0)
    if name in ('cxx_throw',):
        ret=mem_u(ctx.r[4],8); rdi=ctx.r[7]; rsi=ctx.r[6]
        try: tn=read_cstr(mem_u(rsi+8,8),256)
        except Exception: tn=b''
        print('CXX_THROW ret=%x type=%x %r obj=%x'%(ret,rsi,tn,rdi),file=sys.stderr)
        save_state(ctx,pc,'/tmp/vm_state_throw.pkl')
        raise RuntimeError('cxx_throw')
    if name in ('sqlite_check',):
        rc=ctx.r[6]
        if rc not in (0,100,101): print('SQLITE_CHECK rc=%d ret=%x'%(rc,mem_u(ctx.r[4],8)),file=sys.stderr)
        return ret_val(ctx,0)
    if name in ('embedded_dlerror',):
        return ret_val(ctx,0)
    if name in ('embedded_dlopen',):
        return ret_val(ctx,0)
    if name in ('embedded_set_hook_callback','embedded_update_ld_library_path'):
        return ret_val(ctx,0)
    if name=='embedded_loader_init_path':
        return ret_val(ctx,0)
    if name=='dlsym':
        nm=read_cstr(ctx.r[6]).decode('utf-8','replace').split('@')[0]
        return ret_val(ctx,NAME_TO_ADDR.get(nm,0))
    if name in ('dlopen','dlclose'):
        return ret_val(ctx,0)
    if name in ('dlerror',):
        return ret_val(ctx,0)
    return ret_val(ctx,0)
def dispatch_stub(ctx,pc):
    name=STUB_NAMES[pc]
    if name=='__probe_zero': return ret_val(ctx,0)
    RECENT.append(('STUB',name,hex(ctx.r[4]),hex(ctx.r[0])))
    STUB_COUNTS[name]=STUB_COUNTS.get(name,0)+1
    if STUB_COUNTS[name]<=5 and name in ('strlen','strtok','strdup','snprintf'): print('STUB',name,'args',[hex(x) for x in [ctx.r[7],ctx.r[6],ctx.r[2],ctx.r[1]]],'str',read_cstr(ctx.r[7])[:80] if name=='strlen' else '',file=sys.stderr)
    # logging only occasionally / unknown
    def arg(i):
        return [ctx.r[7],ctx.r[6],ctx.r[2],ctx.r[1],ctx.r[8],ctx.r[9]][i]
    def cstr(i):
        return read_cstr(arg(i))
    try:
        # ---- host filesystem backend (session files live in a real temp dir) ----
        def _fill_stat(st):
            b=bytearray(144)
            struct.pack_into('<Q',b,0,st.st_dev); struct.pack_into('<Q',b,8,st.st_ino); struct.pack_into('<Q',b,16,st.st_nlink)
            struct.pack_into('<I',b,24,st.st_mode); struct.pack_into('<I',b,28,st.st_uid); struct.pack_into('<I',b,32,st.st_gid)
            struct.pack_into('<Q',b,40,st.st_rdev); struct.pack_into('<Q',b,48,st.st_size); struct.pack_into('<Q',b,56,getattr(st,'st_blksize',4096)); struct.pack_into('<Q',b,64,getattr(st,'st_blocks',0))
            struct.pack_into('<Q',b,72,int(st.st_atime)); struct.pack_into('<Q',b,80,getattr(st,'st_atime_ns',0)%10**9)
            struct.pack_into('<Q',b,88,int(st.st_mtime)); struct.pack_into('<Q',b,96,getattr(st,'st_mtime_ns',0)%10**9)
            struct.pack_into('<Q',b,104,int(st.st_ctime)); struct.pack_into('<Q',b,112,getattr(st,'st_ctime_ns',0)%10**9)
            return bytes(b)
        if name in ('open','open64','__open_2','__openat_2'):
            if name=='__openat_2': path=cstr(1); flags=arg(2)
            else: path=cstr(0); flags=arg(1) if name.startswith('__open') else arg(1)
            try: fd=os.open(path,flags,0o600)
            except OSError as e: fd=-e.errno
            return ret_val(ctx,fd&0xffffffffffffffff)
        if name in ('close',):
            try: os.close(arg(0)); return ret_val(ctx,0)
            except OSError as e: return ret_val(ctx,(-e.errno)&0xffffffffffffffff)
        if name in ('read',):
            try: data=os.read(arg(0),arg(2)); mem_write(arg(1),data); return ret_val(ctx,len(data))
            except OSError as e: return ret_val(ctx,(-e.errno)&0xffffffffffffffff)
        if name in ('write',):
            try: n=os.write(arg(0),mem_read(arg(1),arg(2))); return ret_val(ctx,n)
            except OSError as e: return ret_val(ctx,(-e.errno)&0xffffffffffffffff)
        if name in ('lseek','lseek64'):
            try: return ret_val(ctx,os.lseek(arg(0),arg(1),arg(2)))
            except OSError as e: return ret_val(ctx,(-e.errno)&0xffffffffffffffff)
        if name in ('fstat','fstat64'):
            try: st=os.fstat(arg(0)); mem_write(arg(1),_fill_stat(st)); return ret_val(ctx,0)
            except OSError as e: return ret_val(ctx,(-e.errno)&0xffffffffffffffff)
        if name in ('stat','lstat','stat64','lstat64'):
            try: pth=cstr(0); st=os.stat(pth) if name.startswith('stat') else os.lstat(pth); mem_write(arg(1),_fill_stat(st)); return ret_val(ctx,0)
            except OSError as e: return ret_val(ctx,(-e.errno)&0xffffffffffffffff)
        if name in ('fstatat','fstatat64','newfstatat'):
            try: st=os.stat(cstr(1).decode('utf-8','replace')); mem_write(arg(2),_fill_stat(st)); return ret_val(ctx,0)
            except OSError as e: return ret_val(ctx,(-e.errno)&0xffffffffffffffff)
        if name in ('ftruncate','ftruncate64'):
            try: os.ftruncate(arg(0),arg(1)); return ret_val(ctx,0)
            except OSError as e: return ret_val(ctx,(-e.errno)&0xffffffffffffffff)
        if name in ('pread','pread64'):
            try: data=os.pread(arg(0),arg(2),arg(3)); mem_write(arg(1),data); return ret_val(ctx,len(data))
            except OSError as e: return ret_val(ctx,(-e.errno)&0xffffffffffffffff)
        if name in ('pwrite','pwrite64'):
            try: n=os.pwrite(arg(0),mem_read(arg(1),arg(2)),arg(3)); return ret_val(ctx,n)
            except OSError as e: return ret_val(ctx,(-e.errno)&0xffffffffffffffff)
        if name in ('access','faccessat'):
            path=cstr(1) if name=='faccessat' else cstr(0)
            mode=arg(2) if name=='faccessat' else arg(1)
            return ret_val(ctx,0 if os.access(path,mode) else 0xffffffffffffffff)
        if name in ('mkdir',):
            try: os.mkdir(cstr(0),arg(1)); return ret_val(ctx,0)
            except FileExistsError: return ret_val(ctx,0)
            except OSError as e: return ret_val(ctx,(-e.errno)&0xffffffffffffffff)
        if name in ('unlink','remove'):
            try: os.unlink(cstr(0)); return ret_val(ctx,0)
            except OSError as e: return ret_val(ctx,(-e.errno)&0xffffffffffffffff)
        if name in ('rename',):
            try: os.rename(cstr(0),cstr(1)); return ret_val(ctx,0)
            except OSError as e: return ret_val(ctx,(-e.errno)&0xffffffffffffffff)
        if name in ('fsync','fdatasync'):
            try: os.fsync(arg(0)); return ret_val(ctx,0)
            except OSError: return ret_val(ctx,0)
        if name in ('mmap','mmap64'):
            addr=arg(0); ln=arg(1); prot=arg(2); flags=arg(3); fd=arg(4); off=arg(5)
            page=(addr if (flags&0x10) and addr else 0)
            if not page:
                page=(MMAP_NEXT[0]+0xfff)&~0xfff; MMAP_NEXT[0]=page+((ln+0xfff)&~0xfff)+0x1000
            try:
                data=os.pread(fd,ln,off) if fd>=0 else b''
            except OSError:
                data=b''
            if len(data)<ln: data+=b'\0'*(ln-len(data))
            mem_write(page,data[:ln]); MMAPS[page]=(ln,fd if fd>=0 else -1,off,bool(prot&2))
            return ret_val(ctx,page)
        if name in ('munmap',):
            page=arg(0); rec=MMAPS.pop(page,None)
            if rec and rec[3] and rec[1]>=0:
                try: os.pwrite(rec[1],mem_read(page,rec[0]),rec[2])
                except OSError: pass
            return ret_val(ctx,0)
        if name in ('msync',):
            page=arg(0); rec=MMAPS.get(page)
            if rec and rec[3] and rec[1]>=0:
                try: os.pwrite(rec[1],mem_read(page,rec[0]),rec[2])
                except OSError: pass
            return ret_val(ctx,0)
        if name=='qsort':
            base=arg(0); n=arg(1); sz=arg(2); comp=arg(3)
            import functools
            items=[(base+i*sz, mem_read(base+i*sz,sz)) for i in range(n)]
            def cmp(a,b):
                r=nested_call(ctx,comp,[a[0],b[0]])
                return r-0x100000000 if r&0x80000000 else r
            items.sort(key=functools.cmp_to_key(cmp))
            for i,(_,dat) in enumerate(items): mem_write(base+i*sz,dat)
            return ret_val(ctx,0)
        if name in ('flock',): return ret_val(ctx,0)
        if name in ('fcntl','fcntl64'):
            fd=arg(0); cmd=arg(1); carg=arg(2)
            if cmd in (0,1030):
                try: nfd=os.dup(fd); return ret_val(ctx,nfd)
                except OSError: return ret_val(ctx,0xffffffffffffffff)
            if cmd==1: return ret_val(ctx,0)
            if cmd==3:
                try: fl=os.get_blocking(fd); return ret_val(ctx,2)
                except: return ret_val(ctx,2)
            return ret_val(ctx,0)
        if name in ('memset','__memset_chk'):
            dst=arg(0); val=arg(1)&0xff; n=arg(2); mem_write(dst,bytes([val])*n); return ret_val(ctx,dst)
        if name in ('memcpy','memmove','__memcpy_chk','__memmove_chk'):
            dst=arg(0); src=arg(1); n=arg(2); mem_write(dst,mem_read(src,n)); return ret_val(ctx,dst)
        if name in ('memcmp','bcmp'):
            a=mem_read(arg(0),arg(2)); b=mem_read(arg(1),arg(2)); return ret_val(ctx,0 if a==b else (1 if a>b else 0xffffffffffffffff))
        if name=='memchr':
            b=mem_read(arg(0),arg(2)); c=arg(1)&0xff; idx=b.find(bytes([c])); return ret_val(ctx,arg(0)+idx if idx>=0 else 0)
        if name=='memmem':
            a=mem_read(arg(0),arg(1)); b=mem_read(arg(2),arg(3)); idx=a.find(b); return ret_val(ctx,arg(0)+idx if idx>=0 else 0)
        if name in ('strlen','__strlen_avx2'):
            s=read_cstr(arg(0),1<<20); return ret_val(ctx,len(s))
        if name=='strnlen':
            s=read_cstr(arg(0),arg(1)); return ret_val(ctx,len(s))
        if name in ('strcmp','strcasecmp'):
            a=cstr(0); b=cstr(1); return ret_val(ctx,0 if a==b else (1 if a>b else 0xffffffffffffffff))
        if name in ('strncmp','strncasecmp'):
            n=arg(2); a=cstr(0)[:n]; b=cstr(1)[:n]; return ret_val(ctx,0 if a==b else (1 if a>b else 0xffffffffffffffff))
        if name in ('strcpy','stpcpy'):
            src=cstr(1); mem_write(arg(0),src+b'\0'); return ret_val(ctx,arg(0)+(len(src) if name=='stpcpy' else 0))
        if name in ('strncpy','__strncpy_chk'):
            n=arg(2); src=cstr(1)[:n]; mem_write(arg(0),src+b'\0'*(n-len(src))); return ret_val(ctx,arg(0))
        if name in ('strcat','strncat'):
            dst=arg(0); s=read_cstr(dst,1<<20); add=cstr(1); n=arg(2) if name=='strncat' else len(add); add=add[:n]; mem_write(dst+len(s),add+b'\0'); return ret_val(ctx,dst)
        if name=='strdup':
            s=cstr(0); p=stub_malloc(len(s)+1); mem_write(p,s+b'\0'); return ret_val(ctx,p)
        if name=='strndup':
            s=cstr(0)[:arg(1)]; p=stub_malloc(len(s)+1); mem_write(p,s+b'\0'); return ret_val(ctx,p)
        if name=='strchr':
            s=read_cstr(arg(0),1<<20); c=arg(1)&0xff; idx=s.find(bytes([c]))
            if idx<0 and c==0: idx=len(s)
            return ret_val(ctx,arg(0)+idx if idx>=0 else 0)
        if name=='strrchr':
            s=read_cstr(arg(0),1<<20); c=arg(1)&0xff; idx=s.rfind(bytes([c])); return ret_val(ctx,arg(0)+idx if idx>=0 else 0)
        if name=='strstr':
            a=cstr(0); b=cstr(1); idx=a.find(b); return ret_val(ctx,arg(0)+idx if idx>=0 else 0)
        if name=='strtok_r':
            # implement simple
            s=arg(0); delim=cstr(1); save=arg(2)
            if s==0: s=mem_u(save,8)
            data=read_cstr(s,1<<20)
            st=0
            while st<len(data) and data[st] in delim: st+=1
            if st>=len(data): mem_w(save,8,0); return ret_val(ctx,0)
            en=st
            while en<len(data) and data[en] not in delim: en+=1
            if en<len(data): mem_w(save,8,s+en+1)
            else: mem_w(save,8,0)
            mem_w(s+en,1,0); return ret_val(ctx,s+st)
        if name=='strtok':
            s=arg(0); delim=cstr(1)
            if s==0: s=STRTOK_STATE['p']
            if not s: return ret_val(ctx,0)
            data=read_cstr(s,1<<20); st=0
            while st<len(data) and data[st] in delim: st+=1
            if st>=len(data): STRTOK_STATE['p']=0; return ret_val(ctx,0)
            en=st
            while en<len(data) and data[en] not in delim: en+=1
            STRTOK_STATE['p']=s+en+1 if en<len(data) else 0; mem_w(s+en,1,0); return ret_val(ctx,s+st)
        if name.startswith('_Znw') or name.startswith('_Zna'):
            return ret_val(ctx,stub_malloc(arg(0)))
        if name.startswith('_Zdl') or name.startswith('_Zda'):
            return ret_val(ctx,0)
        if name in ('__cxa_guard_acquire',):
            p=arg(0); v=mem_u(p,8)
            if v==0: mem_w(p,8,1); return ret_val(ctx,1)
            return ret_val(ctx,0)
        if name in ('__cxa_guard_release',):
            return ret_val(ctx,0)
        if name in ('__cxa_guard_abort',):
            return ret_val(ctx,0)
        if name in ('__cxa_throw','__cxa_rethrow'):
            print('CXX THROW',name,file=sys.stderr); raise RuntimeError('cxx throw')
        if name in ('malloc','__libc_malloc'):
            return ret_val(ctx,stub_malloc(arg(0)))
        if name in ('calloc',):
            n=arg(0)*arg(1); p=stub_malloc(n); mem_write(p,b'\0'*n); return ret_val(ctx,p)
        if name in ('realloc',):
            old=arg(0); n=arg(1); p=stub_malloc(n)
            if old:
                # no size metadata; copy up to n (danger); use dict sizes later
                mem_write(p,mem_read(old,n))
            return ret_val(ctx,p)
        if name in ('free','cfree'): return ret_val(ctx,0)
        if name in ('memalign','aligned_alloc','posix_memalign'):
            if name=='posix_memalign':
                p=stub_malloc(arg(2)); mem_w(arg(0),8,p); return ret_val(ctx,0)
            return ret_val(ctx,stub_malloc(arg(1) if name=='aligned_alloc' else (arg(1) if arg(0)<=16 else arg(0))))
        if name in ('__stack_chk_fail','__assert_fail','abort'):
            print('ABORT/CHKFAIL',name,'rdi=%x'%arg(0),'ret=%x'%mem_u(ctx.r[4],8),'recent',list(RECENT)[-20:],file=sys.stderr)
            save_state(ctx,pc,'/tmp/vm_state_abort.pkl')
            raise RuntimeError(name)
        if name in ('__cxa_atexit','__cxa_finalize','__cxa_thread_atexit_impl'):
            return ret_val(ctx,0)
        if name in ('__errno_location','__errno'):
            return ret_val(ctx,TLS_BASE+0x8000)
        if name in ('isspace','isalpha','isdigit','isalnum','isprint','isxdigit','isupper','islower','ispunct','iscntrl','isgraph','isblank','isascii'):
            v=arg(0)
            if name=='isascii': return ret_val(ctx,1 if v<128 else 0)
            if v>=128: return ret_val(ctx,0)
            ch=chr(v); fn={'isspace':ch.isspace,'isalpha':ch.isalpha,'isdigit':ch.isdigit,'isalnum':ch.isalnum,'isprint':ch.isprintable(),'isxdigit':ch in '0123456789abcdefABCDEF','isupper':ch.isupper,'islower':ch.islower,'ispunct':bool(ch.isprintable() and not ch.isalnum() and not ch.isspace()),'iscntrl':ord(ch)<32 or ord(ch)==127,'isgraph':bool(ch.isprintable() and not ch.isspace()),'isblank':ch in ' \t'}[name]
            return ret_val(ctx,1 if fn else 0)
        if name in ('toupper','tolower'):
            v=arg(0)
            if v>=128: return ret_val(ctx,v)
            return ret_val(ctx,ord(chr(v).upper() if name=='toupper' else chr(v).lower()))
        if name in ('__ctype_b_loc',):
            # return pointer to pointer table in TLS area; create ascii types
            p=TLS_BASE+0x9000; q=TLS_BASE+0x9100
            mem_w(p,8,q)
            for i in range(256):
                v=0x400 if (chr(i).isspace() if i<128 else False) else 0
                if i<128 and (chr(i).isalpha()): v|=0x100
                if i<128 and (chr(i).isdigit()): v|=0x800
                mem_w(q+i*2,2,v)
            return ret_val(ctx,p)
        if name in ('__ctype_tolower_loc',):
            p=TLS_BASE+0x9200; q=TLS_BASE+0x9300; mem_w(p,8,q)
            for i in range(256): mem_w(q+i*4,4,(chr(i).lower().ord() if i<128 and chr(i).isalpha() else i))
            return ret_val(ctx,p)
        if name.startswith('pthread_mutex') or name.startswith('pthread_rwlock') or name.startswith('pthread_cond') or name in ('pthread_once','_ZNSt6__ndk111__call_onceERVmPvPFvS2_E','pthread_self','pthread_create','pthread_join','pthread_detach','pthread_setspecific','pthread_getspecific','pthread_key_create','pthread_key_delete','pthread_attr_init','pthread_attr_destroy','pthread_attr_setdetachstate','pthread_attr_setstacksize'):
            if name=='pthread_create':
                if arg(0): mem_w(arg(0),8,0x1234)
                return ret_val(ctx,0)
            if name in ('pthread_cond_wait','pthread_cond_timedwait','pthread_cond_signal','pthread_cond_broadcast'):
                return ret_val(ctx,0)
            if name=='pthread_once':
                once=arg(0); init=arg(1); val=mem_u(once,4)
                if val!=0: return ret_val(ctx,0)
                mem_w(once,4,2)
                return invoke_cb(ctx,init,0,0,0)
            if name=='_ZNSt6__ndk111__call_onceERVmPvPFvS2_E':
                flag=arg(0); argp=arg(1); fn=arg(2); val=mem_u(flag,8)
                if val!=0: return ret_val(ctx,0)
                mem_w(flag,8,1)
                return invoke_cb(ctx,fn,argp,0,0)
            if name=='pthread_self': return ret_val(ctx,0x1234)
            if name=='pthread_getspecific': return ret_val(ctx,0)
            if name=='pthread_setspecific': return ret_val(ctx,0)
            return ret_val(ctx,0)
        if name in ('clock_gettime','gettimeofday'):
            ns=time.time_ns()
            if name=='gettimeofday':
                mem_write(arg(0), struct.pack('<QQ',ns//10**9, (ns%10**9)//1000));
                if arg(1): mem_write(arg(1), b'\0'*8)
            else:
                clk=arg(0); ts=arg(1)
                mem_write(ts, struct.pack('<QQ', ns//10**9, ns%10**9))
            return ret_val(ctx,0)
        if name in ('time',):
            t=int(time.time());
            if arg(0): mem_w(arg(0),8,t)
            return ret_val(ctx,t)
        if name in ('getrandom','getentropy'):
            n=arg(1) if name=='getrandom' else arg(1); p=arg(0)
            # deterministic pseudo random seeded fixed? use os.urandom for now
            data=os.urandom(min(n,1<<20)); mem_write(p,data); return ret_val(ctx,len(data))
        if name in ('arc4random',):
            return ret_val(ctx,int.from_bytes(os.urandom(4),'little'))
        if name in ('arc4random_buf',):
            n=arg(1); mem_write(arg(0),os.urandom(min(n,1<<20))); return ret_val(ctx,0)
        if name in ('__system_property_get',):
            return ret_val(ctx,0)
        if name in ('srand','srandom'): return ret_val(ctx,0)
        if name in ('rand','random'): return ret_val(ctx,0x1234567)
        if name in ('sleep','usleep','nanosleep'): return ret_val(ctx,0)
        if name in ('sysconf',): return ret_val(ctx,4096)
        if name in ('setenv','unsetenv','getenv'):
            if name=='setenv': return ret_val(ctx,0)
            return ret_val(ctx,0)
        if name in ('snprintf','sprintf','vsnprintf','fprintf','printf','fputs','perror'):
            def get_iarg(idx):
                if idx<6: return [ctx.r[7],ctx.r[6],ctx.r[2],ctx.r[1],ctx.r[8],ctx.r[9]][idx]
                return mem_u(ctx.r[4]+8+8*(idx-6),8)
            def fmt_string(fmt, start_idx):
                out=bytearray(); ai=start_idx; i=0
                while i<len(fmt):
                    c=fmt[i]
                    if c!=37:
                        out.append(c); i+=1; continue
                    i+=1
                    if i>=len(fmt): break
                    if fmt[i]==37: out.append(37); i+=1; continue
                    spec_start=i
                    # flags
                    flags=b''
                    while i<len(fmt) and chr(fmt[i]) in '-+ #0': flags+=bytes([fmt[i]]); i+=1
                    width=None
                    if i<len(fmt) and fmt[i]==42:
                        width=get_iarg(ai); ai+=1; i+=1
                    else:
                        st=i
                        while i<len(fmt) and 48<=fmt[i]<=57: i+=1
                        if i>st: width=int(fmt[st:i])
                    prec=None
                    if i<len(fmt) and fmt[i]==46:
                        i+=1
                        if i<len(fmt) and fmt[i]==42:
                            prec=get_iarg(ai); ai+=1; i+=1
                        else:
                            st=i
                            while i<len(fmt) and 48<=fmt[i]<=57: i+=1
                            prec=int(fmt[st:i]) if i>st else 0
                    # length modifiers
                    lm=b''
                    while i<len(fmt) and fmt[i] in b'hljztL': lm+=bytes([fmt[i]]); i+=1
                    if i>=len(fmt): break
                    conv=chr(fmt[i]); i+=1
                    neg=False; val=0; sv=None
                    if conv in 'diuoxXp':
                        bits=64 if (b'l' in lm or b'z' in lm or conv=='p' or b'j' in lm) else 32
                        if conv in 'di':
                            raw=get_iarg(ai); ai+=1
                            # sign extend according to bits
                            raw &= (1<<64)-1
                            if bits==32 and raw & 0x80000000:
                                sv=-( (~raw + 1) & 0xffffffff )
                            else:
                                sv=raw-(1<<64) if raw&(1<<63) else raw
                            val=abs(sv); neg=sv<0
                        else:
                            raw=get_iarg(ai); ai+=1
                            if bits==32: raw &= 0xffffffff
                            val=raw
                        if conv in 'di': sval=str(val)
                        elif conv=='u': sval=str(val)
                        elif conv=='x': sval=format(val,'x')
                        elif conv=='X': sval=format(val,'X')
                        elif conv=='o': sval=format(val,'o')
                        elif conv=='p': sval='0x'+format(val&0xffffffffffffffff,'x')
                        if prec is not None:
                            if prec==0 and val==0: sval=''
                            elif len(sval)<prec: sval='0'*(prec-len(sval))+sval
                        if conv=='p':
                            if width and len(sval)<width: sval=' '*(width-len(sval))+sval
                            out+=sval.encode(); continue
                        if width and len(sval)+ (1 if neg or (b'+' in flags) else 0) < width:
                            padc=48 if (b'0' in flags and b'-' not in flags and prec is None) else 32
                            need=width-len(sval)-(1 if neg or b'+' in flags else 0)
                            if b'-' in flags:
                                sval=sval+' '*need
                            elif padc==48:
                                sval='0'*need+sval
                            else:
                                sval=' '*need+sval
                        if neg: sval='-'+sval
                        elif b'+' in flags and conv in 'di': sval='+'+sval
                        out+=sval.encode()
                    elif conv=='s':
                        ptr=get_iarg(ai); ai+=1
                        if ptr==0: sval=b'(null)'
                        else:
                            sval=read_cstr(ptr, (prec if prec is not None else 1<<20))
                            if prec is not None: sval=sval[:prec]
                        if width and len(sval)<width:
                            if b'-' in flags: sval=sval+b' '*(width-len(sval))
                            else: sval=b' '*(width-len(sval))+sval
                        out+=sval
                    elif conv=='c':
                        v=get_iarg(ai); ai+=1; out.append(v&0xff)
                    elif conv=='n':
                        ptr=get_iarg(ai); ai+=1
                        if ptr: mem_w(ptr,4,len(out))
                    else:
                        # unsupported conv; skip arg for simple
                        pass
                return bytes(out)
            if name in ('snprintf',):
                dst=arg(0); size=arg(1); fmt=read_cstr(arg(2),1<<20); data=fmt_string(fmt,3)
                data=data[:max(0,size-1)] if size>0 else b''
                if size>0: mem_write(dst,data+b'\0')
                return ret_val(ctx,len(data))
            if name=='sprintf':
                dst=arg(0); fmt=read_cstr(arg(1),1<<20); data=fmt_string(fmt,2); mem_write(dst,data+b'\0'); return ret_val(ctx,len(data))
            if name=='vsnprintf':
                dst=arg(0); size=arg(1); fmt=read_cstr(arg(2),1<<20)
                # va_list pointer at arg3; read args from memory? implement simple
                data=fmt_string(fmt,3)
                data=data[:max(0,size-1)] if size>0 else b''
                if size>0: mem_write(dst,data+b'\0')
                return ret_val(ctx,len(data))
            if name=='printf':
                fmt=read_cstr(arg(0),1<<20); data=fmt_string(fmt,1); print('OUT:',data.decode('utf-8','replace'),end='',file=sys.stdout); return ret_val(ctx,len(data))
            if name=='fprintf':
                fmt=read_cstr(arg(1),1<<20); data=fmt_string(fmt,2); fp=arg(0)
                st=HOST_FP.get(fp)
                if st:
                    try: os.write(st['fd'],data)
                    except OSError: pass
                return ret_val(ctx,len(data))
            if name=='fputs':
                sb=cstr(0); fp=arg(1)
                st=HOST_FP.get(fp)
                if st:
                    try: os.write(st['fd'],sb)
                    except OSError: pass
                return ret_val(ctx,len(sb))
            if name=='perror':
                s=cstr(0); print('PERROR',s,file=sys.stderr); return ret_val(ctx,0)
        if name in ('fopen','fopen64'):
            path=cstr(0); mode=cstr(1)
            flags=os.O_RDONLY
            if b'+' in mode: flags=os.O_RDWR
            if b'w' in mode: flags=(os.O_RDWR if b'+' in mode else os.O_WRONLY)|os.O_CREAT|0x200
            elif b'a' in mode: flags=(os.O_RDWR if b'+' in mode else os.O_WRONLY)|os.O_CREAT|os.O_APPEND
            try: fd=os.open(path,flags,0o600)
            except OSError: return ret_val(ctx,0)
            ptr=0x650000000000+HOST_FP_NEXT[0]; HOST_FP_NEXT[0]+=1
            HOST_FP[ptr]={'fd':fd,'eof':False}
            return ret_val(ctx,ptr)
        if name in ('fclose',):
            fp=arg(0); st=HOST_FP.pop(fp,None)
            if st:
                try: os.close(st['fd'])
                except OSError: pass
            return ret_val(ctx,0)
        if name in ('fileno',):
            fp=arg(0); st=HOST_FP.get(fp); return ret_val(ctx,st['fd'] if st else -1)
        if name in ('fread',):
            buf=arg(0); sz=arg(1); cnt=arg(2); fp=arg(3); st=HOST_FP.get(fp)
            if not st: return ret_val(ctx,0)
            data=os.read(st['fd'],sz*cnt) if sz*cnt>0 else b''
            if not data: st['eof']=True
            else: mem_write(buf,data)
            return ret_val(ctx,len(data)//sz if sz else 0)
        if name in ('fwrite',):
            buf=arg(0); sz=arg(1); cnt=arg(2); fp=arg(3); st=HOST_FP.get(fp)
            if not st: return ret_val(ctx,0)
            try: n=os.write(st['fd'],mem_read(buf,sz*cnt)) if sz*cnt>0 else 0
            except OSError: n=0
            return ret_val(ctx,n//sz if sz else 0)
        if name in ('fseek',):
            fp=arg(0); off=arg(1); whence=arg(2); st=HOST_FP.get(fp)
            if off>=1<<63: off-=1<<64
            if st:
                st['eof']=False
                try: os.lseek(st['fd'],off,whence)
                except OSError: return ret_val(ctx,-1)
            return ret_val(ctx,0)
        if name in ('ftell','ftello'):
            fp=arg(0); st=HOST_FP.get(fp)
            if not st: return ret_val(ctx,-1)
            try: return ret_val(ctx,os.lseek(st['fd'],0,1))
            except OSError: return ret_val(ctx,-1)
        if name in ('feof',):
            fp=arg(0); st=HOST_FP.get(fp); return ret_val(ctx,1 if (st and st['eof']) else 0)
        if name in ('fflush',):
            return ret_val(ctx,0)
        if name in ('fgets',):
            buf=arg(0); n=arg(1); fp=arg(2); st=HOST_FP.get(fp)
            if not st or n<=0: return ret_val(ctx,0)
            data=bytearray()
            while len(data)<n-1:
                try: ch=os.read(st['fd'],1)
                except OSError: ch=b''
                if not ch: st['eof']=True; break
                data+=ch
                if ch==b'\n': break
            if not data: return ret_val(ctx,0)
            mem_write(buf,bytes(data)+b'\0'); return ret_val(ctx,buf)
        if name in ('getc','fgetc'):
            fp=arg(0); st=HOST_FP.get(fp)
            if not st: return ret_val(ctx,0xffffffffffffffff)
            try: ch=os.read(st['fd'],1)
            except OSError: ch=b''
            if not ch: st['eof']=True; return ret_val(ctx,0xffffffffffffffff)
            return ret_val(ctx,ch[0])
        if name in ('putc','fputc'):
            c=arg(0)&0xff; fp=arg(1); st=HOST_FP.get(fp)
            if st:
                try: os.write(st['fd'],bytes([c]))
                except OSError: pass
            return ret_val(ctx,c)
        if name in ('__open_2',):
            path=cstr(0).decode('utf-8','replace'); flags=arg(1); return ret_val(ctx,VFS.open(path,flags))
        if name in ('__openat_2',):
            path=cstr(1).decode('utf-8','replace'); flags=arg(2); return ret_val(ctx,VFS.open(path,flags))
        if name in ('open','open64'):
            path=cstr(0).decode('utf-8','replace'); flags=arg(1); fd=VFS.open(path,flags)
            if 'sqlite' in path: print('OPEN',path,hex(flags),'->',fd,'len',len(VFS.files.get(os.path.basename(path),b'')),file=sys.stderr)
            return ret_val(ctx,fd)
        if name in ('close',):
            VFS.close(arg(0)); return ret_val(ctx,0)
        if name in ('read',):
            data=VFS.read(arg(0),arg(2)); mem_write(arg(1),data)
            if 'sqlite' in VFD_NAMES.get(arg(0),''): print('READ',arg(0),arg(2),'->',len(data),file=sys.stderr)
            return ret_val(ctx,len(data))
        if name in ('write',):
            data=mem_read(arg(1),arg(2)); n=VFS.write(arg(0),data)
            if 'sqlite' in VFD_NAMES.get(arg(0),''): print('WRITE',arg(0),arg(2),'->',n,file=sys.stderr)
            return ret_val(ctx,n)
        if name in ('fstat',):
            b=VFS.stat(arg(0))
            if b is None: return ret_val(ctx,0xfffffffffffffff7)
            mem_write(arg(1),b)
            nm=VFD_NAMES.get(arg(0),'')
            if 'sqlite' in nm: print('FSTAT',arg(0),nm,'size',len(VFS.fds[arg(0)].data) if arg(0) in VFS.fds else -1,file=sys.stderr)
            return ret_val(ctx,0)
        if name in ('lseek','lseek64'):
            fd=arg(0); off=arg(1); whence=arg(2); f=VFS.fds.get(fd)
            if f:
                if whence==0: f.pos=off
                elif whence==1: f.pos+=off
                elif whence==2: f.pos=len(f.data)+off
                if 'sqlite' in VFD_NAMES.get(fd,''): print('LSEEK',fd,off,whence,'->',f.pos,file=sys.stderr)
                return ret_val(ctx,f.pos)
            return ret_val(ctx,0xffffffffffffffff)
        if name in ('stat','lstat','stat64','lstat64'):
            path=cstr(0).decode('utf-8','replace'); b=VFS.stat_path(path)
            if b is None: return ret_val(ctx,0xfffffffffffffffe)
            mem_write(arg(1),b); return ret_val(ctx,0)
        if name in ('access','faccessat'):
            path=cstr(0).decode('utf-8','replace'); nameonly=os.path.basename(path)
            return ret_val(ctx,0 if nameonly in VFS.files else 0xffffffffffffffff)
        if name in ('mkdir',):
            return ret_val(ctx,0)
        if name in ('unlink','remove'):
            path=cstr(0).decode('utf-8','replace'); n=os.path.basename(path)
            VFS.files.pop(n,None); return ret_val(ctx,0)
        if name in ('rename',):
            a=os.path.basename(cstr(0).decode()); b=os.path.basename(cstr(1).decode())
            if a in VFS.files: VFS.files[b]=VFS.files.pop(a)
            return ret_val(ctx,0)
        if name=='dlopen':
            path=cstr(0).decode('utf-8','replace'); print('DLOPEN',path,file=sys.stderr); return ret_val(ctx,0x680000000000)
        if name=='dlsym':
            nm=cstr(1).decode('utf-8','replace').split('@')[0]
            val=resolve_sym(nm)
            print('DLSYM',nm,'->',hex(val),file=sys.stderr)
            return ret_val(ctx,val)
        if name in ('dlclose','dlerror'):
            return ret_val(ctx,0)
        if name in ('dl_iterate_phdr',):
            return ret_val(ctx,0)
        if name in ('socket','socketpair'):
            return ret_val(ctx,0xffffffffffffffff)
        if name in ('ioctl','setsockopt','getsockopt','connect','bind','listen','accept','send','recv','sendto','recvfrom','shutdown'):
            return ret_val(ctx,0xffffffffffffffff)
        if name=='SHA1':
            data=mem_read(arg(0),arg(1)); md=hashlib.sha1(data).digest(); out=arg(2)
            if out==0:
                out=TLS_BASE+0xa000
            mem_write(out,md); return ret_val(ctx,out)
        if name in ('SHA1_Init','MD5_Init','SHA256_Init'):
            ctxptr=arg(0); HASH_STATES[ctxptr]=hashlib.sha1() if name.startswith('SHA1') else (hashlib.md5() if name.startswith('MD5') else hashlib.sha256()); return ret_val(ctx,1)
        if name in ('SHA1_Update','MD5_Update','SHA256_Update'):
            if arg(0) in HASH_STATES: HASH_STATES[arg(0)].update(mem_read(arg(1),arg(2)))
            return ret_val(ctx,1)
        if name in ('SHA1_Final','MD5_Final','SHA256_Final'):
            md=arg(0); ctxptr=arg(1); h=HASH_STATES.pop(ctxptr,hashlib.sha1())
            mem_write(md,h.digest()); return ret_val(ctx,1)
        if name in ('ftruncate','ftruncate64'):
            fd=arg(0); ln=arg(1); f=VFS.fds.get(fd)
            if 'sqlite' in VFD_NAMES.get(fd,''): print('FTRUNC',fd,ln,file=sys.stderr)
            if f:
                if ln<len(f.data): del f.data[ln:]
                else: f.data.extend(b'\0'*(ln-len(f.data)))
                for n,d in VFS.files.items():
                    if d is f.data: pass
            return ret_val(ctx,0)
        if name in ('pread','pread64'):
            fd=arg(0); buf=arg(1); cnt=arg(2); off=arg(3); f=VFS.fds.get(fd)
            if not f: return ret_val(ctx,0xfffffffffffffff7)
            data=bytes(f.data[off:off+cnt]); mem_write(buf,data)
            if 'sqlite' in VFD_NAMES.get(fd,''): print('PREAD',fd,off,cnt,'->',len(data),file=sys.stderr)
            return ret_val(ctx,len(data))
        if name in ('pwrite','pwrite64'):
            fd=arg(0); buf=arg(1); cnt=arg(2); off=arg(3); f=VFS.fds.get(fd)
            if not f: return ret_val(ctx,0xfffffffffffffff7)
            data=mem_read(buf,cnt)
            if off+len(data)>len(f.data): f.data.extend(b'\0'*(off+len(data)-len(f.data)))
            f.data[off:off+len(data)]=data
            if 'sqlite' in VFD_NAMES.get(fd,''): print('PWRITE',fd,off,cnt,file=sys.stderr)
            return ret_val(ctx,len(data))
        if name in ('mmap','mmap64'):
            addr=arg(0); ln=arg(1); prot=arg(2); flags=arg(3); fd=arg(4); off=arg(5)
            page=(addr if (flags&0x10) and addr else 0)
            if not page:
                page=(MMAP_NEXT[0]+0xfff)&~0xfff; MMAP_NEXT[0]=page+((ln+0xfff)&~0xfff)+0x1000
            f=VFS.fds.get(fd) if fd>=0 else None
            data=bytes(f.data[off:off+ln]) if f else b''
            if len(data)<ln: data+=b'\0'*(ln-len(data))
            mem_write(page,data[:ln])
            MMAPS[page]=(ln,fd if f else -1,off,bool(prot&2))
            if f and 'sqlite' in VFD_NAMES.get(fd,''): print('MMAP',fd,off,ln,hex(page),prot,flags,file=sys.stderr)
            return ret_val(ctx,page)
        if name in ('munmap',):
            page=arg(0); ln=arg(1); rec=MMAPS.pop(page,None)
            if rec and rec[3] and rec[1]>=0 and rec[1] in VFS.fds:
                data=mem_read(page,rec[0]); f=VFS.fds[rec[1]]
                if rec[2]+len(data)>len(f.data): f.data.extend(b'\0'*(rec[2]+len(data)-len(f.data)))
                f.data[rec[2]:rec[2]+len(data)]=data
            return ret_val(ctx,0)
        if name in ('msync',): return ret_val(ctx,0)
        if name in ('mprotect',): return ret_val(ctx,0)
        if name in ('getpagesize',): return ret_val(ctx,4096)
        if name in ('fcntl','fcntl64'):
            fd=arg(0); cmd=arg(1); carg=arg(2)
            if cmd in (0,1030):
                f=VFS.fds.get(fd)
                if not f: return ret_val(ctx,0xffffffffffffffff)
                nfd=VFS.next_fd; VFS.next_fd+=1
                v=VFile.__new__(VFile); v.data=f.data; v.pos=f.pos; v.writable=f.writable; VFS.fds[nfd]=v
                return ret_val(ctx,nfd)
            if cmd==1: return ret_val(ctx,0)
            if cmd==2: return ret_val(ctx,0)
            if cmd==3:
                f=VFS.fds.get(fd); return ret_val(ctx,(2 if f and f.writable else 0))
            if cmd==4: return ret_val(ctx,0)
            if cmd in (5,6,7,8,9,10,11,12,13,14,15):
                if cmd==5 and carg:
                    # F_UNLCK
                    try: mem_w(carg+0,2,2)  # l_type (short)
                    except: pass
                return ret_val(ctx,0)
            return ret_val(ctx,0)
        if name in ('fsync','fdatasync','sync','syncfs'):
            return ret_val(ctx,0)
        if name in ('getuid','geteuid','getgid','getegid','setuid','seteuid','setgid','setegid'):
            return ret_val(ctx,0)
        if name in ('fchown','chown','fchmod','chmod','lchown'):
            return ret_val(ctx,0)
        if name in ('syscall','__syscall'):
            nr=arg(0); a1=arg(1); a2=arg(2); a3=arg(3); a4=arg(4); a5=arg(5)
            if nr in (186,39,201): return ret_val(ctx,1234)
            if nr in (102,104,107,108): return ret_val(ctx,0)
            if nr==202: return ret_val(ctx,0)
            if nr==228:
                # clock_gettime(clock_id, timespec*)
                ns=time.time_ns(); mem_write(a2,struct.pack('<QQ',ns//10**9,ns%10**9)); return ret_val(ctx,0)
            if nr==96:
                ns=time.time_ns(); mem_write(a1,struct.pack('<QQ',ns//10**9,(ns%10**9)//1000)); return ret_val(ctx,0)
            if nr==318:
                mem_write(a1,os.urandom(min(a2,1<<20))); return ret_val(ctx,a2)
            print('SYSCALLFN',nr,hex(a1),hex(a2),file=sys.stderr)
            return ret_val(ctx,0xffffffffffffffea)
        if name in ('_ZNSt6thread15_M_start_threadESt10unique_ptrINS_6_StateESt14default_deleteIS1_EEPFvvE','_ZNSt6thread6detachEv','_ZNSt6thread4joinEv','_ZNSt6thread6_StateD2Ev'):
            return ret_val(ctx,0)
        if name in ('gettid',): return ret_val(ctx,1234)
        if name in ('umask',): return ret_val(ctx,0o22)
        if name in ('chdir',):
            try: os.chdir(cstr(0).decode('utf-8','replace')); return ret_val(ctx,0)
            except OSError: return ret_val(ctx,0xffffffffffffffff)
        if name in ('getcwd',):
            try: b=os.getcwd().encode()+b'\0'; mem_write(arg(0),b[:arg(1)]); return ret_val(ctx,arg(0))
            except Exception: return ret_val(ctx,0)
        if name in ('madvise','sched_yield','sync','syncfs','prctl'): return ret_val(ctx,0)
        if name in ('readlink','readlinkat'):
            try:
                path=cstr(0).decode('utf-8','replace') if name=='readlink' else cstr(1).decode('utf-8','replace')
                buf=arg(1) if name=='readlink' else arg(2); sz=arg(2) if name=='readlink' else arg(3)
                t=os.readlink(path).encode(); mem_write(buf,t[:sz]); return ret_val(ctx,min(len(t),sz))
            except OSError: return ret_val(ctx,0xffffffffffffffff)
        if name in ('realpath',):
            try:
                p=os.path.realpath(cstr(0).decode('utf-8','replace')).encode()+b'\0'; mem_write(arg(1),p); return ret_val(ctx,arg(1))
            except Exception: return ret_val(ctx,0)
        if name in ('getpid',): return ret_val(ctx,1234)
        if name in ('getenv',):
            nm=cstr(0).decode(); val=os.environ.get(nm)
            p=stub_malloc(len(val)+1) if val else 0
            if val: mem_write(p,val.encode()+b'\0')
            return ret_val(ctx,p)
        if name in ('strerror_r','__xpg_strerror_r'):
            err=arg(0); buf=arg(1); ln=arg(2); msg=('error %d'%err).encode()+b'\0'
            mem_write(buf,msg[:max(1,ln)]); return ret_val(ctx,0)
        if name in ('strerror',): return ret_val(ctx,0)
        if name in ('strtod',): return ret_val(ctx,0)
        if name in ('atoi',):
            try: return ret_val(ctx,int(cstr(0).strip() or b'0'))
            except: return ret_val(ctx,0)
        if name in ('strtol','strtoll','strtoul','strtoull','__isoc23_strtol','__isoc23_strtoul','__isoc23_strtoll','__isoc23_strtoull'):
            txt=cstr(0).decode('latin1','ignore').strip(); base=arg(2) if arg(2) else 10
            try:
                # strip leading sign/parse
                sign=-1 if txt.startswith('-') else 1
                t=txt.lstrip('+-')
                if base==0:
                    if t.startswith(('0x','0X')): val=int(t,16)
                    elif t.startswith('0') and len(t)>1: val=int(t,8)
                    else: val=int(t,10)
                else: val=int(t,base)
                val*=sign
            except Exception: val=0
            if arg(1): mem_w(arg(1),8,0)
            return ret_val(ctx,val&0xffffffffffffffff)
        if name in ('__isoc23_sscanf','sscanf'):
            # minimal parse not now
            return ret_val(ctx,0)
        if name in ('curl_share_init',): return ret_val(ctx,0x750000000001)
        if name in ('curl_share_cleanup',): return ret_val(ctx,0)
        if name in ('curl_share_setopt',): return ret_val(ctx,0)
        if name in ('curl_multi_init',): return ret_val(ctx,0x750000000002)
        if name in ('curl_multi_cleanup','curl_multi_add_handle','curl_multi_remove_handle'): return ret_val(ctx,0)
        if name in ('curl_multi_perform',):
            if arg(1): mem_w(arg(1),4,0)
            return ret_val(ctx,0)
        if name in ('curl_multi_info_read',): return ret_val(ctx,0)
        if name in ('curl_easy_duphandle',):
            return ret_val(ctx,0x740000000000+len(CURL_STATE)+1)
        if name in ('curl_version_info',):
            return ret_val(ctx,0)
        if name in ('curl_global_init','curl_global_cleanup'):
            return ret_val(ctx,0)
        if name=='curl_global_init_mem':
            return ret_val(ctx,0)
        if name in ('curl_easy_init',):
            h=0x740000000000+len(CURL_STATE)+1; CURL_STATE[h]={}; print('CURL_INIT',hex(h),file=sys.stderr); return ret_val(ctx,h)
        if name in ('curl_easy_cleanup',):
            CURL_STATE.pop(arg(0),None); return ret_val(ctx,0)
        if name in ('curl_easy_reset',):
            CURL_STATE[arg(0)]={}; return ret_val(ctx,0)
        if name in ('curl_easy_setopt',):
            h=arg(0); opt=arg(1); val=arg(2); st=CURL_STATE.setdefault(h,{})
            if opt==10002: st['url']=read_cstr(arg(2),8192); print('CURL_SET_URL',read_cstr(arg(2),256),file=sys.stderr)
            elif opt==20011: st['writefn']=val
            elif opt==10001: st['writedata']=val
            elif opt==20079: st['headerfn']=val
            elif opt==10029: st['headerdata']=val
            elif opt==10023: st['headers']=val
            elif opt==10015: st['postfields']=val
            elif opt in (60,30120): st['postfieldsize']=val
            elif opt==10165: st['postfields']=val; st['postfieldsize']=len(read_cstr(val,1<<20))
            elif opt==10036: st['customrequest']=read_cstr(val,256)
            elif opt==47: st['post']=val!=0
            elif opt==80: st['post']=False
            elif opt==44: st['nobody']=val!=0
            elif opt in (155,156,13): st['timeout']=val
            elif opt==10018: st['useragent']=read_cstr(val,512)
            elif opt==10102: st['acceptencoding']=read_cstr(val,128)
            elif opt in (64,81,52,61,99,43,10230,10065,10031,10082,10203,10100,10103): pass
            else:
                CURL_UNKNOWN_OPTS[opt]=CURL_UNKNOWN_OPTS.get(opt,0)+1
            return ret_val(ctx,0)
        if name in ('curl_slist_append',):
            head=arg(0); s=read_cstr(arg(1),8192)
            node=stub_malloc(16); mem_w(node,8,0); mem_w(node+8,8,0)
            data=stub_malloc(len(s)+1); mem_write(data,s+b'\0'); mem_w(node,8,data)
            if head:
                p=head
                for _ in range(10000):
                    nxt=mem_u(p+8,8)
                    if not nxt: break
                    p=nxt
                mem_w(p+8,8,node)
            else: head=node
            return ret_val(ctx,head)
        if name in ('curl_slist_free_all',):
            return ret_val(ctx,0)
        if name in ('curl_easy_escape','curl_easy_escape2'):
            h=arg(0); s=read_cstr(arg(1),8192); import urllib.parse
            enc=urllib.parse.quote_from_bytes(s,safe=b'').encode(); p=stub_malloc(len(enc)+1); mem_write(p,enc+b'\0'); return ret_val(ctx,p)
        if name in ('curl_free',):
            return ret_val(ctx,0)
        if name in ('curl_easy_getinfo',):
            h=arg(0); info=arg(1); out=arg(2); st=CURL_STATE.get(h,{})
            if not st or 'httpcode' not in st:
                cands=[(k,v) for k,v in CURL_STATE.items() if 'httpcode' in v]
                if cands: st=max(cands,key=lambda kv:kv[0])[1]
            if info==0x200002:
                mem_w(out,4,st.get('httpcode',0)); return ret_val(ctx,0)
            if info==0x100001:
                u=st.get('url',b''); p=stub_malloc(len(u)+1); mem_write(p,u+b'\0'); mem_w(out,8,p); return ret_val(ctx,0)
            if info==0x100012:
                ct=st.get('content_type',b''); p=stub_malloc(len(ct)+1); mem_write(p,ct+b'\0'); mem_w(out,8,p); return ret_val(ctx,0)
            return ret_val(ctx,0)
        if name in ('curl_easy_strerror',):
            msg=('curl err %d'%arg(0)).encode(); p=stub_malloc(len(msg)+1); mem_write(p,msg+b'\0'); return ret_val(ctx,p)
        if name in ('curl_version',):
            s=b'libcurl/8.0.0'; p=stub_malloc(len(s)+1); mem_write(p,s+b'\0'); return ret_val(ctx,p)
        if name in ('curl_easy_perform','curl_easy_perform2'):
            h=arg(0); st=CURL_STATE.get(h,{})
            if not st or not st.get('url'):
                cands=[(k,v) for k,v in CURL_STATE.items() if v.get('url')]
                if cands: st=max(cands,key=lambda kv:kv[0])[1]
            url=st.get('url',b'').decode('utf-8','replace')
            print('CURL_PERFORM',h,st.get('url'),file=sys.stderr)
            if not url:
                return ret_val(ctx,3)
            hdrs=[]
            node=st.get('headers',0)
            for _ in range(1000):
                if not node: break
                dp=mem_u(node,8); hdrs.append(read_cstr(dp,8192).decode('latin1'))
                node=mem_u(node+8,8)
            method='GET'
            if st.get('post'): method='POST'
            if 'customrequest' in st:
                cr=st['customrequest']
                method=cr.decode('latin1') if isinstance(cr,bytes) else str(cr)
            body=b''
            if method in ('POST','PUT','PATCH') or 'postfields' in st:
                pf=st.get('postfields',0); sz=st.get('postfieldsize',None)
                if pf:
                    if sz is None: body=cstr_mem(pf)
                    else: body=mem_read(pf,sz)
            status,rhdrs,rbody=HTTP_HANDLER(url,method,hdrs,body)
            st['httpcode']=status; st['content_type']=b''; st['effective_url']=url.encode()
            for k,v in rhdrs:
                if k.lower()=='content-type': st['content_type']=v.encode('latin1')
            print('CURL_ST', {k:(v if isinstance(v,(int,bytes)) else str(v)) for k,v in st.items()}, file=sys.stderr)
            # header callback
            hfn=st.get('headerfn',0); hdata=st.get('headerdata',0)
            if hfn:
                hb=('HTTP/1.1 %d X\r\n'%status).encode()
                for k,v in rhdrs: hb+=('%s: %s\r\n'%(k,v)).encode('latin1')
                hb+=b'\r\n'
                p=stub_malloc(len(hb)); mem_write(p,hb)
                nested_call(ctx,hfn,[p,1,len(hb),hdata])
            wfn=st.get('writefn',0); wdata=st.get('writedata',0)
            if wfn:
                p=stub_malloc(max(1,len(rbody)))
                if rbody: mem_write(p,rbody)
                rv=nested_call(ctx,wfn,[p,1,len(rbody),wdata])
                print('CURL_WRITE_CB',hex(wfn),hex(wdata),'rv',hex(rv),file=sys.stderr)
            elif wfn==0 and rbody:
                pass
            print('CURL',method,url,'hdrs',len(hdrs),'body',len(body),'->',status,len(rbody),file=sys.stderr)
            return ret_val(ctx,0)
        # logging unknown
        print('UNKNOWN STUB',name,hex(pc),'rdi=%x rsi=%x rdx=%x ret=%x'%(arg(0),arg(1),arg(2),mem_u(ctx.r[4],8)),file=sys.stderr)
        save_state(ctx,pc)
        raise RuntimeError('unknown stub '+name)
    except Exception as e:
        if isinstance(e,RuntimeError) and str(e).startswith('unknown stub'): raise
        print('STUB ERR',name,e,file=sys.stderr); raise


def cstr_mem(addr):
    b=bytearray(); i=0
    while i<8192:
        c=mem_u(addr+i,1)
        if not c: break
        b.append(c); i+=1
    return bytes(b)
_NEST_DEPTH=[0]
def nested_call(ctx, func, args, ret_sentinel=0x641000000000):
    import struct as _st
    oldr=ctx.r[:]; oldflags=ctx.rdflags(); oldx=[x[:] for x in ctx.xmm]
    depth=_NEST_DEPTH[0]; _NEST_DEPTH[0]+=1
    STACK_TOP=0x6e0000000000; sp=STACK_TOP+depth*0x100000-0x1000
    mem_w(sp,8,ret_sentinel)
    ctx.r[4]=sp
    for i,a in enumerate(args[:6]):
        if i==0: ctx.r[7]=a
        elif i==1: ctx.r[6]=a
        elif i==2: ctx.r[2]=a
        elif i==3: ctx.r[1]=a
        elif i==4: ctx.r[8]=a
        elif i==5: ctx.r[9]=a
    pc=func; steps=0
    try:
        while pc!=ret_sentinel:
            if pc in EXTRA_NAMES: pc=dispatch_extra(ctx,pc); steps+=1; continue
            if pc in STUB_NAMES: pc=dispatch_stub(ctx,pc); steps+=1; continue
            if pc==CALLBACK_SENTINEL:
                orig_ret,orig_rsp=CALLBACK_STACK.pop(); ctx.r[4]=(orig_rsp+8)&0xffffffffffffffff; ctx.r[0]=0; pc=orig_ret; continue
            if pc==TRAMP:
                ctx.r[0]=0; ctx.r[4]=once_state['retrsp']+8; pc=once_state['retaddr']; continue
            blk=get_block(pc)
            for ins in blk:
                try:
                    pc,term=exec_ins(ctx,ins); steps+=1
                except Exception:
                    save_state(ctx,ins[3],'/tmp/vm_state_nested.pkl'); raise
                if term: break
            if steps and steps%2000000<len(blk): print('NEST',steps,'pc',hex(pc),file=sys.stderr)
            if steps and steps%10000000<len(blk):
                DRV_STATE['resume_pc']=pc
                try: save_state(ctx,pc,'/tmp/vm_state_nested.pkl')
                except Exception: pass
            if steps>300000000: raise RuntimeError('nested call too long')
        ret=ctx.r[0]
    finally:
        _NEST_DEPTH[0]-=1
        ctx.r=oldr; ctx.xmm=oldx; ctx.wrflags(oldflags)
    return ret


def run_start(entry, regs, ret_sentinel=0x640000000000, max_steps=20000000, ctx=None):
    if ctx is None:
        ctx=Ctx()
        for i,k in enumerate(GPR): ctx.r[i]=regs.get(k,0)
        mem_pages[TLS_BASE]=bytearray(PAGE)
        mem_pages[TLS_BASE][0x28:0x30]=struct.pack('<Q',0x1122334455667788)
    pc=entry; steps=0; blocks=0; t=time.time()
    try:
        while pc!=ret_sentinel:
            if pc==CALLBACK_SENTINEL:
                orig_ret,orig_rsp=CALLBACK_STACK.pop()
                ctx.r[4]=(orig_rsp+8)&0xffffffffffffffff; ctx.r[0]=0; pc=orig_ret; steps+=1; continue
            if pc in EXTRA_NAMES:
                pc=dispatch_extra(ctx,pc); steps+=1; continue
            if pc in STUB_NAMES:
                pc=dispatch_stub(ctx,pc); steps+=1; continue
            if pc==TRAMP:
                ctx.r[0]=0; ctx.r[4]=once_state['retrsp']+8; pc=once_state['retaddr']; continue
            if pc not in INSNS and _cs is None:
                print('MISSING PC',hex(pc),'steps',steps,'rax',hex(ctx.r[0]),'rdi',hex(ctx.r[7]),'rsi',hex(ctx.r[6])); print('RECENT',list(RECENT),file=sys.stderr); break
            RECENT.append(('BLK',hex(pc)))
            blk=get_block(pc); blocks+=1
            for ins in blk:
                try:
                    pc,term=exec_ins(ctx,ins); steps+=1
                except Exception:
                    save_state(ctx,ins[3],'/tmp/vm_state_unsupported.pkl'); raise
                if ctx.fault: raise RuntimeError('fault '+ctx.fault+' at '+hex(ins[3]))
                if term: break
            if steps and steps%10000000<len(blk):
                print('PROGRESS',steps,'pc',hex(pc),'t',time.time()-t,file=sys.stderr); save_state(ctx,pc,'/tmp/vm_state_periodic.pkl')
            if steps and steps%2000000<len(blk) and steps%10000000>=len(blk):
                print('PROGRESS',steps,'pc',hex(pc),'t',time.time()-t,file=sys.stderr)
            if steps>=max_steps:
                print('STOP MAX steps',steps,'pc',hex(pc)); print('RECENT',list(RECENT),file=sys.stderr); print('STUBCOUNTS',STUB_COUNTS,file=sys.stderr); save_state(ctx,pc); break
    except Exception as e:
        print('ERROR',type(e),e,'steps',steps,'pc',hex(pc)); raise
    print('DONE steps',steps,'blocks',blocks,'pc',hex(pc),'rax',hex(ctx.r[0]),'rdx',hex(ctx.r[2]),'time',time.time()-t)
    return ctx

def _elf_dynamic_symbols(path):
    """Return (value, name) for defined entries in an ELF64 dynamic symbol table."""
    try:
        data=Path(path).read_bytes()
    except OSError:
        return []
    if len(data)<0x40 or data[:4]!=b'\x7fELF' or data[4]!=2:
        return []
    e_shoff=struct.unpack_from('<Q',data,0x28)[0]
    e_shentsize=struct.unpack_from('<H',data,0x3a)[0]
    e_shnum=struct.unpack_from('<H',data,0x3c)[0]
    if not e_shoff or not e_shnum or e_shentsize<64:
        return []
    secs=[]
    for i in range(e_shnum):
        off=e_shoff+i*e_shentsize
        if off+64>len(data): break
        name,typ,flags,addr,soff,size,link,info,align,entsize=struct.unpack_from('<IIQQQQIIQQ',data,off)
        secs.append((typ,soff,size,link,entsize))
    out=[]
    for typ,soff,size,link,entsize in secs:
        if typ!=11: continue  # SHT_DYNSYM
        if link>=len(secs): continue
        _,str_off,str_size,_,_=secs[link]
        if str_off+str_size>len(data): continue
        step=entsize or 24
        for off in range(soff,soff+size,step):
            if off+24>len(data): break
            st_name,st_info,st_other,st_shndx,st_value,st_size=struct.unpack_from('<IBBHQQ',data,off)
            if st_shndx==0 or st_name>=str_size: continue
            end=data.find(b'\x00',str_off+st_name,str_off+str_size)
            if end<0: continue
            nm=data[str_off+st_name:end].decode('utf-8','replace')
            out.append((st_value,nm))
    return out

def _dump_extra_insns():
    out=os.environ.get('MISUZU_VIDEO_VM_DUMP_INSNS')
    if out and FALLBACK_INSNS:
        target=Path(out)
        merged={}
        if target.exists():
            try: merged=pickle.loads(zlib.decompress(target.read_bytes()))
            except Exception: merged={}
        merged.update(FALLBACK_INSNS)
        target.write_bytes(zlib.compress(pickle.dumps(merged)))
        print('DUMP_INSNS',len(FALLBACK_INSNS),'total',len(merged),'->',out,file=sys.stderr)

EXTRA_NAMES={}
if __name__=='__main__':
    base=None
    for l in Path('/tmp/base_load/maps.txt').read_text().splitlines():
        p=l.split()
        if p[3].endswith('libdrm_client.so'):
            a=int(p[0],16)
            if base is None or a<base: base=a
    print('libdrm_client base',hex(base),file=sys.stderr)
    mpbase=None
    for l in Path('/tmp/base_load/maps.txt').read_text().splitlines():
        p=l.split()
        if p[3].endswith('libmediaplatform.so'):
            a=int(p[0],16)
            if mpbase is None or a<mpbase: mpbase=a
    apmbase=None
    for l in Path('/tmp/base_load/maps.txt').read_text().splitlines():
        p=l.split()
        if p[3].endswith('libandroidappmusic.so'):
            a=int(p[0],16)
            if apmbase is None or a<apmbase: apmbase=a
    cppbase=None
    for l in Path('/tmp/base_load/maps.txt').read_text().splitlines():
        p=l.split()
        if p[3].endswith('libc++_shared.so'):
            a=int(p[0],16)
            if cppbase is None or a<cppbase: cppbase=a
    if cppbase:
        EXTRA_NAMES[cppbase+0xbb010]='cxx_throw'
    if apmbase:
        EXTRA_NAMES[apmbase+0x3e2500]='li197_log'
    if mpbase:
        MPBASE[0]=mpbase
        EXTRA_NAMES[mpbase+0x127f70]='sem_wait'
        EXTRA_NAMES[mpbase+0x127f10]='sem_signal'
        EXTRA_NAMES[mpbase+0xbae90]='cache_init'
        EXTRA_NAMES[mpbase+0xe0250]='http_start_sync'
    ssbase=None
    for l in Path('/tmp/base_load/maps.txt').read_text().splitlines():
        p=l.split()
        if p[3].endswith('libstoreservicescore.so'):
            a=int(p[0],16)
            if ssbase is None or a<ssbase: ssbase=a
    if ssbase:
        EXTRA_NAMES[ssbase+0x1478a0]='url_error_zero'
        EXTRA_NAMES[ssbase+0x147aa0]='url_response_fake'
        EXTRA_NAMES[ssbase+0x1a3de0]='underlying_fake'
    EXTRA_NAMES.update({
        base+0x21880:'hybris_init_libs',
        base+0x17560:'embedded_dlsym_in',
        base+0x175f0:'embedded_dlerror', base+0x17510:'embedded_dlopen',
        base+0x21c70:'android_log_print', base+0x21d90:'android_log_write',
        base+0x21df0:'_resolv_set_nameservers_for_net',
        base+0x17510:'embedded_dlopen', base+0x175a0:'embedded_update_ld_library_path',
        base+0x17800:'embedded_set_hook_callback', base+0x17400:'embedded_loader_init_path',
    })
    # intercept libc / libm / libhybris hook function entries with our stubs
    try:
        stub_names_set=set(STUB_NAMES.values())
        path_base={}
        for l in Path('/tmp/base_load/maps.txt').read_text().splitlines():
            p=l.split()
            if len(p)>=4 and p[3].startswith('/'):
                a=int(p[0],16)
                if p[3] not in path_base or a<path_base[p[3]]: path_base[p[3]]=a
        cnt=0
        for path,base0 in path_base.items():
            bn=Path(path).name
            if not Path(path).is_file(): continue
            if bn in ('libc.so.6','libc.so','libm.so.6','libm.so','libpthread.so.0'):
                for val,nm in _elf_dynamic_symbols(path):
                    nm=nm.split('@')[0]
                    if nm in stub_names_set:
                        STUB_NAMES[base0+val]=nm; cnt+=1
            elif bn=='libhybris-core.so':
                for val,nm in _elf_dynamic_symbols(path):
                    nm=nm.split('@')[0]
                    if nm.startswith('_hybris_hook_'):
                        hn=nm[len('_hybris_hook_'):]
                        if hn in stub_names_set:
                            STUB_NAMES[base0+val]=hn; cnt+=1
    except Exception as e:
        print('libc/hybris intercept err',e,file=sys.stderr)
    entry=base+0x25800
    STACK_BASE=0x6f0000000000; STACK_TOP=STACK_BASE+0x200000; sp=STACK_TOP-0x1000
    def wstr(addr,s): mem_write(addr,s.encode()+b'\0'); return addr
    rt=os.environ.get('MISUZU_VIDEO_VM_RUNTIME','/home/lyjw/native-lite-test/runtime')
    ses=os.environ.get('MISUZU_VIDEO_VM_SESSION','/tmp/vminput'); lib64=rt+'/rootfs/system/lib64'
    try: aid=Path(ses,'ANDROID_ID').read_text().strip()
    except OSError: aid='ef59b47828c7ae6b'
    # load session files recursively into VFS (basename keys)
    vf={}
    for fp in Path(ses).rglob('*'):
        if fp.is_file(): vf[fp.name]=fp.read_bytes()
    VFS.reset(vf)
    p_base=wstr(sp+0x100,ses); p_lib=wstr(sp+0x200,lib64); p_dev=wstr(sp+0x300,'Music/5.0.2/Android/10/Pixel 8/7663314/en-US/en-US/'+aid)
    cfgp=sp+0x80
    for i,v in enumerate([p_base,p_lib,0,0,p_dev,0,0,0,0,0]): mem_w(cfgp+8*i,8,v)
    ret=0x640000000000; mem_w(sp,8,ret)
    regs={k:0 for k in GPR}; regs['rsp']=sp; regs['rdi']=cfgp

    ctx=None
    import pickle,zlib
    VM_LOCK.acquire()
    def load_snap(path):
        d=pickle.loads(zlib.decompress(Path(path).read_bytes()))
        mem_pages.clear(); mem_pages.update({k:bytearray(v) for k,v in d['pages'].items()})
        VFS.files={k:bytearray(v) for k,v in d.get('vfs_files',{}).items()}
        VFS.fds=d.get('vfs_fds',{})
        alloc_ptr[0]=d['alloc']; c=d['ctx']
        DRV_STATE.clear(); DRV_STATE.update(d.get('drv',{}))
        CURL_STATE.clear(); CURL_STATE.update(d.get('curl',{}))
        return c,d
    def save_snap(c,path):
        save_state(c,0,path)
    def make_cstr(s):
        b=s if isinstance(s,bytes) else s.encode(); p=stub_malloc(len(b)+1); mem_write(p,b+b'\x00'); return p
    def make_stdstring(b):
        n=len(b); p=stub_malloc(32); mem_write(p,b'\x00'*32)
        if n<=22:
            mem_w(p,1,(n<<1)&0xff); mem_write(p+1,b+b'\x00'); return p
        d=stub_malloc(n+1); mem_write(d,b+b'\x00')
        mem_w(p,8,((n+1)&~1)|1); mem_w(p+8,8,n); mem_w(p+16,8,d); return p
    rd=os.environ.get('RESUME_DRIVER')
    if rd:
        ctx,d=load_snap(rd)
        entry=d['pc']; print('RESUMED DRIVER',DRV_STATE,'pc',hex(entry),file=sys.stderr)
        if entry:
            DRV_STATE['resume_pc']=entry
        else:
            DRV_STATE.pop('resume_pc',None)
    else:
        if os.environ.get('LOAD_STATE'):
            ctx,d=load_snap(os.environ['LOAD_STATE'])
            entry=d['pc']; print('LOADED STATE at',hex(entry),file=sys.stderr)
            if DRV_STATE.get('stage') and entry:
                DRV_STATE['resume_pc']=entry
            else:
                ctx=run_start(entry,{},ret,max_steps=int(os.environ.get('MAXSTEPS','20000000')),ctx=ctx)
                DRV_STATE.clear(); DRV_STATE['stage']='init'
        else:
            ctx=run_start(entry,regs,ret,max_steps=int(os.environ.get('MAXSTEPS','500000000')))
            DRV_STATE.clear(); DRV_STATE['stage']='init'
    if ctx is None: raise SystemExit(1)
    while True:
        stage=DRV_STATE.get('stage')
        if stage=='init':
            print('INIT rax',hex(ctx.r[0]),file=sys.stderr)
            sess=nested_call(ctx,base+0x22820,[]); DRV_STATE.pop('resume_pc',None)
            adam=make_cstr(os.environ.get('MISUZU_VIDEO_VM_ADAM','1718892420').encode()); uri=make_cstr(os.environ.get('MISUZU_VIDEO_VM_URI','skd://itunes.apple.com/p828454411/c0').encode())
            pko=stub_malloc(16); mem_write(pko,b'\x00'*16)
            DRV_STATE.update({'stage':'getpk','sess':sess,'adam':adam,'uri':uri,'pko':pko})
            save_snap(ctx,'/tmp/vm_state_drv_init.pkl')
            _dump_extra_insns()
            if os.environ.get('STOP_AFTER_INIT'): break
        elif stage=='getpk':
            print('GETPK start resume_pc',hex(DRV_STATE.get('resume_pc',0)),file=sys.stderr)
            if DRV_STATE.get('resume_pc'):
                rpc=DRV_STATE.pop('resume_pc')
                ctx=run_start(rpc,{},0x641000000000,max_steps=500000000,ctx=ctx)
                ck=ctx.r[0]; DRV_STATE['stage']='getpk'; save_snap(ctx,'/tmp/vm_state_drv_getpk.pkl') if False else None
            else:
                ck=nested_call(ctx,base+0x1d730,[DRV_STATE['adam'],DRV_STATE['uri'],DRV_STATE['pko']]); DRV_STATE.pop('resume_pc',None)
            ckb=read_cstr(ck,1<<20) if ck else b''
            print('GETPK ck',hex(ck),len(ckb),ckb[:32],file=sys.stderr)
            pkey_obj=mem_u(DRV_STATE['pko'],8) if DRV_STATE.get('pko') else 0
            DRV_STATE.update({'stage':'decrypt','ck':ck,'ckb':ckb,'pkey_obj':pkey_obj})
            print('PKEY_OBJ',hex(pkey_obj),file=sys.stderr)
            save_snap(ctx,'/tmp/vm_state_drv_getpk.pkl')
            _dump_extra_insns()
            if not ck: break
            if os.environ.get('STOP_AFTER_GETPK'): break
        elif stage=='decrypt':
            if DRV_STATE.get('resume_pc'):
                rpc=DRV_STATE.pop('resume_pc'); ctx=run_start(rpc,{},0x641000000000,max_steps=500000000,ctx=ctx)
            else:
                st=make_stdstring(DRV_STATE['ckb']); cout=stub_malloc(16); mem_write(cout,b'\x00'*16)
                DRV_STATE['decrypt_cout']=cout; DRV_STATE['decrypt_st']=st
                pkarg=DRV_STATE.get('pkey_obj') or st
                nested_call(ctx,base+0x22970,[cout,DRV_STATE['sess'],pkarg]); DRV_STATE.pop('resume_pc',None)
            cout=DRV_STATE.get('decrypt_cout',0)
            pctx=mem_u(cout,8) if cout else 0; print('PCTX',hex(pctx),file=sys.stderr)
            kdptr=nested_call(ctx,base+0x22b40,[pctx]) if pctx else 0
            kdslot=mem_u(kdptr,8) if kdptr else 0
            kd=mem_u(kdslot,4) if kdslot else 0
            print('KDCTX',hex(kdptr),hex(kdslot),hex(kd),file=sys.stderr)
            DRV_STATE.update({'stage':'nfc','pctx':pctx,'kdptr':kdptr,'kdslot':kdslot,'kd':kd})
            save_snap(ctx,'/tmp/vm_state_drv_decrypt.pkl')
            _dump_extra_insns()
            if not kd: break
            if os.environ.get('STOP_AFTER_DECRYPT'): break
        elif stage=='nfc':
            kdptr=DRV_STATE.get('kdptr',0)
            if kdptr and DRV_STATE.get('kdslot') is None:
                slot=mem_u(kdptr,8); token=mem_u(slot,4) if slot else 0
                DRV_STATE['kdslot']=slot; DRV_STATE['kd']=token
            batch_in=os.environ.get('MISUZU_VIDEO_VM_SAMPLE_BATCH')
            if batch_in:
                raw=Path(batch_in).read_bytes()
                samples=[]; pos=0
                while pos+4<=len(raw):
                    ln=int.from_bytes(raw[pos:pos+4],'little'); pos+=4
                    if pos+ln>len(raw): raise ValueError('truncated sample batch')
                    samples.append(raw[pos:pos+ln]); pos+=ln
                if pos!=len(raw): raise ValueError('trailing bytes in sample batch')
                outs=[]
                for idx,sample in enumerate(samples):
                    inp=stub_malloc(len(sample)); mem_write(inp,sample)
                    outp=stub_malloc(len(sample)); mem_write(outp,b'\x00'*len(sample))
                    rc=nested_call(ctx,base+0x22b80,[DRV_STATE['kd'],4,inp,outp,len(sample)])
                    if rc!=0:
                        raise RuntimeError('NfcR failed rc=%#x sample=%d len=%d'%(rc,idx,len(sample)))
                    outb=mem_read(outp,len(sample))
                    outs.append(outb)
                    if idx==0 or (idx+1)%50==0 or idx+1==len(samples):
                        print('NFC_BATCH',idx+1,'/',len(samples),'rc',hex(rc),'len',len(outb),file=sys.stderr)
                out_path=os.environ.get('MISUZU_VIDEO_VM_OUT_BATCH')
                if out_path:
                    blob=bytearray()
                    for outb in outs:
                        blob+=len(outb).to_bytes(4,'little')+outb
                    Path(out_path).write_bytes(bytes(blob))
                print('NFC_DONE',len(outs),file=sys.stderr)
                _dump_extra_insns()
                DRV_STATE['stage']='done'
                if out_path:
                    save_snap(ctx, out_path + '.done.pkl')
                break
            try: sample=Path(os.environ.get('MISUZU_VIDEO_VM_SAMPLE','/tmp/mv_v_sample1.bin')).read_bytes()
            except Exception: sample=b''
            if DRV_STATE.get('resume_pc'):
                rpc=DRV_STATE.pop('resume_pc'); ctx=run_start(rpc,{},0x641000000000,max_steps=500000000,ctx=ctx)
                rc=ctx.r[0]; outp=DRV_STATE.get('nfc_outp',0)
            else:
                inp=stub_malloc(len(sample)); mem_write(inp,sample); outp=stub_malloc(len(sample)); mem_write(outp,b'\x00'*len(sample))
                DRV_STATE['nfc_inp']=inp; DRV_STATE['nfc_outp']=outp
                rc=nested_call(ctx,base+0x22b80,[DRV_STATE['kd'],4,inp,outp,len(sample)]); DRV_STATE.pop('resume_pc',None)
            outb=mem_read(outp,len(sample)); Path('/tmp/vm_sample1_out.bin').write_bytes(outb)
            print('NFC rc',hex(rc),'outlen',len(outb),'head',outb[:24].hex(),file=sys.stderr)
            _dump_extra_insns()
            DRV_STATE['stage']='done'; save_snap(ctx,'/tmp/vm_state_drv_done.pkl')
            break
        else:
            break
