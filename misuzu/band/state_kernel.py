"""State program, precompiled to plain Python.

The band program turns a 32 KiB kdContext and an arena into the 8,448-byte
decryption state.  This module is the compiled form of that program plus the
small memory model it needs; call :func:`run_state`.
"""

from __future__ import annotations

import struct

_M32 = 0xFFFFFFFF
_M64 = 0xFFFFFFFFFFFFFFFF
M32 = _M32
M64 = _M64
_MIN32 = -(1 << 31)
_MAX32 = 1 << 32

_UNPACK_H = struct.Struct("<H").unpack_from
_UNPACK_I = struct.Struct("<I").unpack_from
_UNPACK_Q = struct.Struct("<Q").unpack_from
_PACK_H = struct.Struct("<H").pack_into
_PACK_I = struct.Struct("<I").pack_into
_PACK_Q = struct.Struct("<Q").pack_into

ADDR = {'ctx': 8771, 'arena': 140736403812352, 'low': 0}

class Ptr:
    __slots__ = ("sp", "off")

    def __init__(self, sp, off=0):
        self.sp = sp
        self.off = int(off) if not isinstance(off, str) else 0

    def num(self, rbps=0x2018):
        if self.sp == "st":
            return self.off & 0xFFFFFFFFFFFFFFFF
        return (ADDR.get(self.sp, 0) + self.off) & 0xFFFFFFFFFFFFFFFF

    def __add__(self, o):
        if isinstance(o, Ptr):
            raise TypeError("ptr + ptr")
        return Ptr(self.sp, self.off + int(o))

    __radd__ = __add__

    def __sub__(self, o):
        if isinstance(o, Ptr):
            raise TypeError("ptr - ptr")
        return Ptr(self.sp, self.off - int(o))

    def __repr__(self):
        return "Ptr(%s,%+#x)" % (self.sp, self.off)


class _Rbp:
    def __sub__(self, o):
        return Ptr("st", 0x2018 - int(o))

    def __add__(self, o):
        return Ptr("st", 0x2018 + int(o))

    def __repr__(self):
        return "RBP"


RBP = _Rbp()


class Mem:
    __slots__ = ("b", "wr", "ptr_slots", "_spaces")

    def __init__(self):
        self.b = {}
        self.wr = []
        self.ptr_slots = {}      # (space, off) -> target (space, off), for 8-byte pointer spills
        self._spaces = {}        # space -> (base, end, bytearray)

    def seed_bytes(self, sp, base, data):
        buf = bytearray(data)
        end = base + len(buf)
        if self.b:
            drop = []
            for (ksp, koff), val in self.b.items():
                if ksp == sp and base <= koff < end:
                    buf[koff - base] = val
                    drop.append((ksp, koff))
            for k in drop:
                del self.b[k]
        self._spaces[sp] = (base, end, buf)

    def zero_space(self, sp, base, length):
        buf = bytearray(length)
        end = base + length
        if self.b:
            drop = []
            for (ksp, koff), val in self.b.items():
                if ksp == sp and base <= koff < end:
                    buf[koff - base] = val
                    drop.append((ksp, koff))
            for k in drop:
                del self.b[k]
        self._spaces[sp] = (base, end, buf)

    def slice_bytes(self, sp, off, length):
        seg = self._spaces.get(sp)
        if seg is not None:
            base, end, buf = seg
            if base <= off and off + length <= end:
                rel = off - base
                return bytes(buf[rel:rel + length])
        return bytes(self.get(sp, off + i, 1) for i in range(length))

    def get(self, sp, off, n):
        seg = self._spaces.get(sp)
        if seg is not None:
            base, end, buf = seg
            if base <= off and off + n <= end:
                rel = off - base
                if n == 1:
                    return buf[rel]
                if n == 4:
                    return _UNPACK_I(buf, rel)[0]
                if n == 8:
                    return _UNPACK_Q(buf, rel)[0]
                if n == 2:
                    return _UNPACK_H(buf, rel)[0]
                return int.from_bytes(buf[rel:rel + n], "little")
            d = self.b
            v = 0
            for i in range(n):
                pos = off + i
                if base <= pos < end:
                    byte = buf[pos - base]
                else:
                    byte = d.get((sp, pos), 0)
                v |= byte << (8 * i)
            return v
        d = self.b
        v = 0
        for i in range(n):
            v |= d.get((sp, off + i), 0) << (8 * i)
        return v

    def put(self, sp, off, n, val):
        seg = self._spaces.get(sp)
        if seg is not None:
            base, end, buf = seg
            if base <= off and off + n <= end:
                rel = off - base
                if n == 1:
                    buf[rel] = val & 0xFF
                elif n == 4:
                    _PACK_I(buf, rel, val & M32)
                elif n == 8:
                    _PACK_Q(buf, rel, val & M64)
                elif n == 2:
                    _PACK_H(buf, rel, val & 0xFFFF)
                else:
                    buf[rel:rel + n] = (val & ((1 << (8 * n)) - 1)).to_bytes(n, "little")
                self.wr.append((sp, off, n))
                return
            d = self.b
            for i in range(n):
                pos = off + i
                byte = (val >> (8 * i)) & 0xFF
                if base <= pos < end:
                    buf[pos - base] = byte
                else:
                    d[(sp, pos)] = byte
            self.wr.append((sp, off, n))
            return
        d = self.b
        for i in range(n):
            d[(sp, off + i)] = (val >> (8 * i)) & 0xFF
        self.wr.append((sp, off, n))

    def load(self, p, n):
        if not isinstance(p, Ptr):
            raise TypeError("deref of non-pointer %r" % (p,))
        sp = p.sp
        off = p.off
        if n == 8:
            tgt = self.ptr_slots.get((sp, off))
            if tgt is not None:
                return Ptr(tgt[0], tgt[1])
        return self.get(sp, off, n)

    def store(self, p, n, val):
        if not isinstance(p, Ptr):
            raise TypeError("store through non-pointer %r" % (p,))
        sp = p.sp
        off = p.off
        slots = self.ptr_slots
        if slots:
            hi = off + n
            dead = [k for k in slots
                    if k[0] == sp and k[1] < hi and off < k[1] + 8]
            for k in dead:
                del slots[k]
        if isinstance(val, Ptr):
            self.put(sp, off, n, val.num() & ((1 << (8 * n)) - 1))
            if n == 8:
                slots[(sp, off)] = (val.sp, val.off)
            return
        self.put(sp, off, n, int(val))

class _Consts:
    pass


C = _Consts()
C.Ptr = Ptr
C._Rbp = _Rbp
for _name, _value in {'BIN_ADD': 0, 'BIN_AND': 5, 'BIN_DIV': 3, 'BIN_EQ': 10, 'BIN_GE': 15, 'BIN_GT': 13, 'BIN_LAND': 16, 'BIN_LE': 14, 'BIN_LOR': 17, 'BIN_LT': 12, 'BIN_MOD': 4, 'BIN_MUL': 2, 'BIN_NE': 11, 'BIN_OR': 6, 'BIN_SHL': 8, 'BIN_SHR': 9, 'BIN_SUB': 1, 'BIN_XOR': 7, 'CALL_ABORT': 7, 'CALL_BYTE': 5, 'CALL_HIDWORD': 1, 'CALL_HIWORD': 3, 'CALL_LOBYTE': 4, 'CALL_LODWORD': 0, 'CALL_LOWORD': 2, 'CALL_ROTL8': 6, 'COP_ADD': 0, 'COP_AND': 3, 'COP_MUL': 2, 'COP_OR': 4, 'COP_SHL': 6, 'COP_SHR': 7, 'COP_SUB': 1, 'COP_XOR': 5, 'E_BIN': 6, 'E_CALL': 9, 'E_CAST': 3, 'E_COND': 7, 'E_DEREF': 4, 'E_ERR': 10, 'E_ID': 2, 'E_IDX': 8, 'E_NUM': 0, 'E_UN': 5, 'E_V6': 1, 'LO_BYTE': 5, 'LO_HIDWORD': 1, 'LO_HIWORD': 3, 'LO_LOBYTE': 4, 'LO_LODWORD': 0, 'LO_LOWORD': 2, 'M32': 4294967295, 'M64': 18446744073709551615, 'S_ASSIGN_DEREF': 1, 'S_ASSIGN_ID': 0, 'S_COMPOUND_DEREF': 3, 'S_COMPOUND_ID': 2, 'S_ERR': 6, 'S_EXPR': 5, 'S_LO_ASSIGN': 4, 'UN_LNOT': 3, 'UN_NEG': 0, 'UN_NOT': 2, 'UN_POS': 1, '_MAX_U32': 4294967296, '_MIN_I32': -2147483648}.items():
    setattr(C, _name, _value)
del _name, _value


_uH = _UNPACK_H
_uI = _UNPACK_I
_uQ = _UNPACK_Q
_pH = _PACK_H
_pI = _PACK_I
_pQ = _PACK_Q
_Ptr = Ptr
_RBP = RBP

def _raise_syntax(msg: str):
    raise SyntaxError(msg)


def _raise_abort():
    raise RuntimeError("abort()")


def _cs8(v: int) -> int:
    v &= 0xFF
    return v - 0x100 if v & 0x80 else v


def _cs16(v: int) -> int:
    v &= 0xFFFF
    return v - 0x10000 if v & 0x8000 else v


def _cs32(v: int) -> int:
    v &= 0xFFFFFFFF
    return v - 0x100000000 if v & 0x80000000 else v


def _cs64(v: int) -> int:
    v &= 0xFFFFFFFFFFFFFFFF
    return v - 0x10000000000000000 if v & 0x8000000000000000 else v


def _cast_dyn(v, w: int, mask: int, signed: bool, sbit: int, ssub: int):
    if isinstance(v, C.Ptr):
        if w >= 8:
            return v
        return v.num() & mask
    v &= mask
    if signed and (v & sbit):
        v -= ssub
    return v


def _coerce_dyn(v, mask: int, signed_narrow: bool, sbit: int, ssub: int):
    if isinstance(v, C.Ptr):
        return v
    v &= mask
    if signed_narrow and (v & sbit):
        v -= ssub
    return v


def _rotl8(x: int, n: int) -> int:
    x &= 0xFF
    n &= 7
    return ((x << n) | (x >> (8 - n))) & 0xFF if n else x


def _iadd(a: int, b: int) -> int:
    return (a + b) & (_M32 if (_MIN32 <= a < _MAX32 and _MIN32 <= b < _MAX32) else _M64)


def _isub(a: int, b: int) -> int:
    return (a - b) & (_M32 if (_MIN32 <= a < _MAX32 and _MIN32 <= b < _MAX32) else _M64)


def _imul(a: int, b: int) -> int:
    return (a * b) & (_M32 if (_MIN32 <= a < _MAX32 and _MIN32 <= b < _MAX32) else _M64)


def _iand(a: int, b: int) -> int:
    return (a & b) & (_M32 if (_MIN32 <= a < _MAX32 and _MIN32 <= b < _MAX32) else _M64)


def _ior(a: int, b: int) -> int:
    return (a | b) & (_M32 if (_MIN32 <= a < _MAX32 and _MIN32 <= b < _MAX32) else _M64)


def _ixor(a: int, b: int) -> int:
    return (a ^ b) & (_M32 if (_MIN32 <= a < _MAX32 and _MIN32 <= b < _MAX32) else _M64)


def _badd(a, b):
    if isinstance(a, (C.Ptr, C._Rbp)) or isinstance(b, (C.Ptr, C._Rbp)):
        return a + b
    return (a + b) & (_M32 if (_MIN32 <= a < _MAX32 and _MIN32 <= b < _MAX32) else _M64)


def _bsub(a, b):
    if isinstance(a, (C.Ptr, C._Rbp)) or isinstance(b, (C.Ptr, C._Rbp)):
        return a - b
    return (a - b) & (_M32 if (_MIN32 <= a < _MAX32 and _MIN32 <= b < _MAX32) else _M64)


def _bmul(a, b):
    if isinstance(a, (C.Ptr, C._Rbp)) or isinstance(b, (C.Ptr, C._Rbp)):
        raise TypeError("pointer arithmetic *")
    return (a * b) & (_M32 if (_MIN32 <= a < _MAX32 and _MIN32 <= b < _MAX32) else _M64)


def _bdiv(a, b):
    if isinstance(a, (C.Ptr, C._Rbp)) or isinstance(b, (C.Ptr, C._Rbp)):
        raise TypeError("pointer arithmetic /")
    mask = _M32 if (_MIN32 <= a < _MAX32 and _MIN32 <= b < _MAX32) else _M64
    return (int(a / b) & mask) if b else 0


def _bmod(a, b):
    if isinstance(a, (C.Ptr, C._Rbp)) or isinstance(b, (C.Ptr, C._Rbp)):
        raise TypeError("pointer arithmetic %")
    mask = _M32 if (_MIN32 <= a < _MAX32 and _MIN32 <= b < _MAX32) else _M64
    return ((a % b) & mask) if b else 0


def _band(a, b):
    if isinstance(a, (C.Ptr, C._Rbp)) or isinstance(b, (C.Ptr, C._Rbp)):
        raise TypeError("pointer arithmetic &")
    return (a & b) & (_M32 if (_MIN32 <= a < _MAX32 and _MIN32 <= b < _MAX32) else _M64)


def _bor(a, b):
    if isinstance(a, (C.Ptr, C._Rbp)) or isinstance(b, (C.Ptr, C._Rbp)):
        raise TypeError("pointer arithmetic |")
    return (a | b) & (_M32 if (_MIN32 <= a < _MAX32 and _MIN32 <= b < _MAX32) else _M64)


def _bxor(a, b):
    if isinstance(a, (C.Ptr, C._Rbp)) or isinstance(b, (C.Ptr, C._Rbp)):
        raise TypeError("pointer arithmetic ^")
    return (a ^ b) & (_M32 if (_MIN32 <= a < _MAX32 and _MIN32 <= b < _MAX32) else _M64)


def _bshl(a, b):
    if isinstance(a, (C.Ptr, C._Rbp)) or isinstance(b, (C.Ptr, C._Rbp)):
        raise TypeError("pointer arithmetic <<")
    return a << (b & 63)


def _bshr(a, b):
    if isinstance(a, (C.Ptr, C._Rbp)) or isinstance(b, (C.Ptr, C._Rbp)):
        raise TypeError("pointer arithmetic >>")
    return a >> (b & 63)


def _bcmp(op: int, a, b) -> int:
    if isinstance(a, (C.Ptr, C._Rbp)) or isinstance(b, (C.Ptr, C._Rbp)):
        raise TypeError("pointer arithmetic cmp")
    if _MIN32 <= a < _MAX32 and _MIN32 <= b < _MAX32:
        a &= _M32
        b &= _M32
    if op == C.BIN_EQ:
        return 1 if a == b else 0
    if op == C.BIN_NE:
        return 1 if a != b else 0
    if op == C.BIN_LT:
        return 1 if a < b else 0
    if op == C.BIN_GT:
        return 1 if a > b else 0
    if op == C.BIN_LE:
        return 1 if a <= b else 0
    return 1 if a >= b else 0


def _bland(a, b) -> int:
    if isinstance(a, (C.Ptr, C._Rbp)) or isinstance(b, (C.Ptr, C._Rbp)):
        raise TypeError("pointer arithmetic &&")
    return 1 if (a and b) else 0


def _blor(a, b) -> int:
    if isinstance(a, (C.Ptr, C._Rbp)) or isinstance(b, (C.Ptr, C._Rbp)):
        raise TypeError("pointer arithmetic ||")
    return 1 if (a or b) else 0


def _lo_assign(cur, val, lcode: int, wide: bool, sh: int) -> int:
    if isinstance(val, C.Ptr):
        raise TypeError("partial write of a pointer value")
    if isinstance(cur, C.Ptr):
        cur = 0
    if lcode == C.LO_LODWORD:
        return (val & _M32) if wide else ((cur & ~_M32) | (val & _M32))
    if lcode == C.LO_HIDWORD:
        return (cur & _M32) | ((val & _M32) << 32)
    if lcode == C.LO_LOWORD:
        return (val & 0xFFFF) if wide else ((cur & ~0xFFFF) | (val & 0xFFFF))
    if lcode == C.LO_HIWORD:
        return (cur & ~0xFFFF0000) | ((val & 0xFFFF) << 16)
    if lcode == C.LO_LOBYTE:
        return (val & 0xFF) if wide else ((cur & ~0xFF) | (val & 0xFF))
    return (cur & ~(0xFF << sh)) | ((val & 0xFF) << sh)


def _cop_apply(cop: int, cur, rhs):
    if cop == C.COP_ADD:
        newv = cur + rhs
    elif cop == C.COP_SUB:
        newv = cur - rhs
    elif cop == C.COP_MUL:
        newv = cur * rhs
    elif cop == C.COP_AND:
        newv = cur & rhs
    elif cop == C.COP_OR:
        newv = cur | rhs
    elif cop == C.COP_XOR:
        newv = cur ^ rhs
    elif cop == C.COP_SHL:
        newv = cur << (rhs & 63)
    else:
        newv = cur >> (rhs & 63)
    if isinstance(newv, C.Ptr):
        raise TypeError("pointer arithmetic assignment")
    return newv

def _run_band_aot(mem, V):
    _spaces = mem._spaces
    _st = _spaces['st'][2]
    _ctx = _spaces['ctx'][2]
    _ctx_len = len(_ctx)
    _arena = _spaces['arena'][2]
    _arena_len = len(_arena)
    _slots = mem.ptr_slots
    _mem_load = mem.load
    _mem_store = mem.store
    def _ld_rel(p, delta, w):
        if not isinstance(p, _Ptr):
            raise TypeError('deref of non-pointer %r' % (p,))
        sp = p.sp
        off = p.off + delta
        if sp == 'ctx' and 0 <= off and off + w <= _ctx_len:
            if w == 1: return _ctx[off]
            if w == 4: return _uI(_ctx, off)[0]
            if w == 2: return _uH(_ctx, off)[0]
            if w == 8: return _uQ(_ctx, off)[0]
        if sp == 'arena' and 0 <= off and off + w <= _arena_len:
            if w == 1: return _arena[off]
            if w == 4: return _uI(_arena, off)[0]
            if w == 2: return _uH(_arena, off)[0]
            if w == 8: return _uQ(_arena, off)[0]
        return _mem_load(_Ptr(sp, off), w)
    def _ld_st8(off, rel):
        tgt = _slots.get(('st', off))
        if tgt is not None:
            return _Ptr(tgt[0], tgt[1])
        return _uQ(_st, rel)[0]
    def _kill_slots(off, hi):
        dead = [k for k in _slots if k[0] == 'st' and k[1] < hi and off < k[1] + 8]
        for k in dead:
            del _slots[k]
    def _st_st1i(off, rel, val):
        if _slots:
            _kill_slots(off, off + 1)
        _st[rel] = val & 0xff
    def _st_st2i(off, rel, val):
        if _slots:
            _kill_slots(off, off + 2)
        _pH(_st, rel, val & 0xffff)
    def _st_st4i(off, rel, val):
        if _slots:
            _kill_slots(off, off + 4)
        _pI(_st, rel, val & 0xffffffff)
    def _st_st8i(off, rel, val):
        if _slots:
            _kill_slots(off, off + 8)
        _pQ(_st, rel, val & 0xffffffffffffffff)
    def _st_st_any(off, rel, w, val):
        if _slots:
            _kill_slots(off, off + w)
        if isinstance(val, _Ptr):
            iv = val.num() & ((1 << (8 * w)) - 1)
            if w == 8:
                _pQ(_st, rel, iv)
                _slots[('st', off)] = (val.sp, val.off)
            elif w == 4:
                _pI(_st, rel, iv)
            elif w == 2:
                _pH(_st, rel, iv)
            else:
                _st[rel] = iv & 0xff
            return
        iv = int(val)
        if w == 8:
            _pQ(_st, rel, iv & 0xffffffffffffffff)
        elif w == 4:
            _pI(_st, rel, iv & 0xffffffff)
        elif w == 2:
            _pH(_st, rel, iv & 0xffff)
        else:
            _st[rel] = iv & 0xff
    _v_a6 = V.get('a6', 0)
    _v_v10 = 0
    _v_v100 = 0
    _v_v101 = 0
    _v_v102 = 0
    _v_v103 = 0
    _v_v104 = 0
    _v_v105 = 0
    _v_v106 = 0
    _v_v107 = 0
    _v_v108 = 0
    _v_v109 = 0
    _v_v11 = 0
    _v_v110 = 0
    _v_v111 = 0
    _v_v112 = 0
    _v_v113 = 0
    _v_v114 = 0
    _v_v115 = 0
    _v_v116 = 0
    _v_v117 = 0
    _v_v118 = 0
    _v_v119 = 0
    _v_v12 = 0
    _v_v120 = 0
    _v_v121 = 0
    _v_v122 = 0
    _v_v123 = 0
    _v_v124 = 0
    _v_v125 = 0
    _v_v126 = 0
    _v_v127 = 0
    _v_v128 = 0
    _v_v129 = 0
    _v_v13 = 0
    _v_v130 = 0
    _v_v14 = 0
    _v_v15 = 0
    _v_v16 = 0
    _v_v17 = 0
    _v_v18 = 0
    _v_v19 = 0
    _v_v20 = 0
    _v_v21 = 0
    _v_v22 = 0
    _v_v23 = 0
    _v_v24 = 0
    _v_v25 = 0
    _v_v26 = 0
    _v_v27 = 0
    _v_v28 = 0
    _v_v29 = 0
    _v_v30 = 0
    _v_v31 = 0
    _v_v32 = 0
    _v_v33 = 0
    _v_v34 = 0
    _v_v35 = 0
    _v_v36 = 0
    _v_v37 = 0
    _v_v38 = 0
    _v_v39 = 0
    _v_v40 = 0
    _v_v41 = 0
    _v_v42 = 0
    _v_v43 = 0
    _v_v44 = 0
    _v_v45 = 0
    _v_v46 = 0
    _v_v47 = 0
    _v_v48 = 0
    _v_v49 = 0
    _v_v50 = 0
    _v_v51 = 0
    _v_v52 = 0
    _v_v53 = 0
    _v_v54 = 0
    _v_v55 = 0
    _v_v56 = 0
    _v_v57 = 0
    _v_v58 = 0
    _v_v59 = 0
    _v_v60 = 0
    _v_v61 = 0
    _v_v62 = 0
    _v_v63 = 0
    _v_v64 = 0
    _v_v65 = 0
    _v_v66 = 0
    _v_v67 = 0
    _v_v68 = 0
    _v_v69 = 0
    _v_v7 = 0
    _v_v70 = 0
    _v_v71 = 0
    _v_v72 = 0
    _v_v73 = 0
    _v_v74 = 0
    _v_v75 = 0
    _v_v76 = 0
    _v_v77 = 0
    _v_v78 = 0
    _v_v79 = 0
    _v_v8 = 0
    _v_v80 = 0
    _v_v81 = 0
    _v_v82 = 0
    _v_v83 = 0
    _v_v84 = 0
    _v_v85 = 0
    _v_v86 = 0
    _v_v87 = 0
    _v_v88 = 0
    _v_v89 = 0
    _v_v9 = 0
    _v_v90 = 0
    _v_v91 = 0
    _v_v92 = 0
    _v_v93 = 0
    _v_v94 = 0
    _v_v95 = 0
    _v_v96 = 0
    _v_v97 = 0
    _v_v98 = 0
    _v_v99 = 0
    _v_v7 = _coerce_dyn(_ld_st8(7960, 40704), 0xffffffff, False, 0x0, 0x0)
    _v_v8 = ((_isub(_imul((-(2031824299)), _ld_rel(_v_v7, 10236, 4)), ((((((231318698) * (_ld_rel(_v_v7, 10236, 4))) & 0xffffffff)) & (2755159892)) & 0xffffffff))) & 0xffffffff)
    _v_v9 = ((_iadd(_isub(_imul((-(909804989)), _ld_rel(_v_v7, 740, 4)), _iand(_imul((-(1819609978)), _ld_rel(_v_v7, 740, 4)), 2728946084)), 1364473042)) & 0xffffffffffffffff)
    _v_v10 = (_ld_rel(_v_v7, 5192, 4)) & 0xffffffff
    _pI(_st, 40888, (_isub(_imul(1431803287, _v_v10), _iand(_imul((-(1431360722)), _v_v10), 1319970558))) & 0xffffffff)
    _v_v11 = _cs32(_ld_rel(_v_v7, 4004, 4))
    _v_v12 = _cs32(_ld_rel(_v_v7, 8604, 4))
    _st_st_any(8040, 40784, 4, _v_v9)
    _pQ(_st, 40880, (_cast_dyn(_v_v9, 1, 0xff, False, 0x80, 0x100)) & 0xffffffffffffffff)
    _v_v10 = (((((_v_v9) >> 8) & 0xff)) & 0xffffffffffffffff)
    _st_st_any(7224, 39968, 8, _v_v9)
    _v_v13 = ((_iadd(_isub(_imul((-(1337977217)), _v_v12), ((((((1619012862) * (_v_v12)) & 0xffffffff)) & (292088064)) & 0xffffffff)), 146044032)) & 0xffffffffffffffff)
    _pI(_st, 40368, (_v_v13) & 0xffffffff)
    _v_v9 = (((((_v_v13) >> 8) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 40544, (((((((((127) * (_v_v12)) & 0xffffffff)) + (128)) & 0xffffffff)) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 40336, (_v_v13) & 0xffffffffffffffff)
    _v_v13 = ((((((((((142560439) * (_v_v11)) & 0xffffffff)) - (((((((285120878) * (_v_v11)) & 0xffffffff)) & (249704244)) & 0xffffffff))) & 0xffffffff)) + (124852122)) & 0xffffffff)) & 0xffffffff
    _st_st8i(7568, 40312, ((_v_v13) & 0xffffffff))
    _v_v14 = (((((_v_v13) >> 8) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 40752, (((_v_v13) & 0xff)) & 0xffffffffffffffff)
    _pI(_st, 40304, (_v_v13) & 0xffffffff)
    _v_v15 = ((_isub(_imul((-(349194159)), _ld_rel(_v_v7, 1036, 4)), _iand(_imul((-(698388318)), _ld_rel(_v_v7, 1036, 4)), 293608726))) & 0xffffffff)
    _v_v16 = _coerce_dyn(_ld_st8(8152, 40896), 0xffffffffffffffff, False, 0x0, 0x0)
    _st[40136] = (_mem_load(_badd(_badd(_v_v16, _ixor(_v_v10, 52)), 14400), 1)) & 0xff
    _v_v15 = ((_cop_apply(0, _v_v15, 146804363)) & 0xffffffff)
    _pI(_st, 40392, (_v_v15) & 0xffffffff)
    _pQ(_st, 40808, (((_v_v15) & 0xff)) & 0xffffffffffffffff)
    _v_v17 = (((((_v_v15) >> 8) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 40240, (_v_v15) & 0xffffffffffffffff)
    _v_v18 = (((((((246221379) * (_ld_rel(_v_v7, 3856, 4))) & 0xffffffff)) - (((((((492442758) * (_ld_rel(_v_v7, 3856, 4))) & 0xffffffff)) & (2762945512)) & 0xffffffff))) & 0xffffffff)) & 0xffffffff
    _v_v10 = (_v_v8) & 0xffffffff
    _v_v19 = ((_iadd(_v_v10, 1377579946)) & 0xffffffff)
    _pI(_st, 40232, (_v_v19) & 0xffffffff)
    _pQ(_st, 40536, (((_v_v19) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 40008, (_v_v19) & 0xffffffffffffffff)
    _v_v20 = (((((_v_v19) >> 8) & 0xff)) & 0xffffffffffffffff)
    _v_v21 = ((_iadd(_v_v18, 1381472756)) & 0xffffffff)
    _v_v22 = _cs32(_mem_load(_badd(_badd(_v_v16, _bxor(_v_v9, 116)), 14400), 1))
    _pQ(_st, 39696, (_mem_load(_badd(_badd(_v_v16, ((((((_v_v21) >> 8) & 0xff)) ^ (153)) & 0xffffffff)), 14400), 1)) & 0xffffffffffffffff)
    _v_v23 = ((_isub(_imul((-(310604865)), _ld_rel(_v_v7, 6824, 4)), _iand(_imul((-(621209730)), _ld_rel(_v_v7, 6824, 4)), 1304470686))) & 0xffffffff)
    _pI(_st, 40816, (_v_v21) & 0xffffffff)
    _pQ(_st, 40744, (((_v_v21) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 40296, (_v_v21) & 0xffffffffffffffff)
    _v_v24 = ((_iadd(_isub(_imul((-(1726072495)), _ld_rel(_v_v7, 8456, 4)), ((((((842822306) * (_ld_rel(_v_v7, 8456, 4))) & 0xffffffff)) & (3809206418)) & 0xffffffff)), 1904603209)) & 0xffffffff)
    _pI(_st, 40408, (_v_v24) & 0xffffffff)
    _pQ(_st, 40760, (((_v_v24) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 39888, (_v_v24) & 0xffffffffffffffff)
    _v_v25 = (((((_v_v24) >> 8) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 40552, (_mem_load(_badd(_badd(_v_v16, _ixor(_v_v14, 23)), 14400), 1)) & 0xffffffffffffffff)
    _v_v26 = ((((((((788535139) * (_ld_rel(_v_v7, 5636, 4))) & 0xffffffff)) - (((((((1577070278) * (_ld_rel(_v_v7, 5636, 4))) & 0xffffffff)) & (3572691824)) & 0xffffffff))) & 0xffffffff)) & 0xffffffff)
    _v_v23 = ((_cop_apply(0, _v_v23, 652235343)) & 0xffffffff)
    _pQ(_st, 40144, (_v_v23) & 0xffffffffffffffff)
    _pQ(_st, 40768, (((_v_v23) & 0xff)) & 0xffffffffffffffff)
    _pI(_st, 40568, (_v_v23) & 0xffffffff)
    _v_v27 = (((((_v_v23) >> 8) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 40576, (_mem_load(_badd(_badd(_v_v16, _ixor(_v_v17, 14)), 14400), 1)) & 0xffffffffffffffff)
    _v_v28 = ((_iadd(_isub(_imul((-(149962107)), _ld_rel(_v_v7, 9940, 4)), _iand(_imul((-(299924214)), _ld_rel(_v_v7, 9940, 4)), 737708470)), 368854235)) & 0xffffffff)
    _v_v29 = _cs32(_mem_load(_badd(_badd(_v_v16, _ixor(_v_v20, 51)), 14400), 1))
    _pQ(_st, 40728, (((_isub(_isub(_imul((-(123)), _ld_rel(_v_v7, 9940, 1)), ((((((10) * (_ld_rel(_v_v7, 9940, 1))) & 0xffffffff)) & (182)) & 0xffffffff)), 37)) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 40424, (_v_v28) & 0xffffffffffffffff)
    _v_v30 = (((((_v_v28) >> 8) & 0xff)) & 0xffffffffffffffff)
    _pI(_st, 40432, (_v_v28) & 0xffffffff)
    _v_v31 = ((_isub(_imul((-(600348933)), _ld_rel(_v_v7, 2224, 4)), _iand(_imul((-(1200697866)), _ld_rel(_v_v7, 2224, 4)), 549760764))) & 0xffffffff)
    _v_v26 = ((_cop_apply(0, _v_v26, 1786345912)) & 0xffffffff)
    _pI(_st, 40280, (_v_v26) & 0xffffffff)
    _pQ(_st, 40712, (((_v_v26) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 40016, (_v_v26) & 0xffffffffffffffff)
    _v_v32 = (((((_v_v26) >> 8) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 40592, (_mem_load(_badd(_badd(_v_v16, _ixor(_v_v30, 68)), 14400), 1)) & 0xffffffffffffffff)
    _v_v33 = ((_iadd(_isub((((1758026105) * (_ld_rel(_v_v7, 2520, 4))) & 0xffffffff), _iand(_imul((-(778915086)), _ld_rel(_v_v7, 2520, 4)), 3567759594)), 1783879797)) & 0xffffffff)
    _pI(_st, 40360, (_v_v33) & 0xffffffff)
    _pQ(_st, 40848, (((_v_v33) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 40320, (_v_v33) & 0xffffffffffffffff)
    _pQ(_st, 40600, (_mem_load(_badd(_badd(_v_v16, _ixor(_v_v25, 240)), 14400), 1)) & 0xffffffffffffffff)
    _v_v30 = (((((((274033181) * (_ld_rel(_v_v7, 6676, 4))) & 0xffffffff)) - (((((((548066362) * (_ld_rel(_v_v7, 6676, 4))) & 0xffffffff)) & (571993802)) & 0xffffffff))) & 0xffffffff)) & 0xffffffff
    _v_v31 = ((_cop_apply(0, _v_v31, 274880382)) & 0xffffffff)
    _pI(_st, 40352, (_v_v31) & 0xffffffff)
    _pQ(_st, 40560, (((_v_v31) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 40400, (_v_v31) & 0xffffffffffffffff)
    _v_v34 = (((((_v_v31) >> 8) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 40720, (_mem_load(_badd(_badd(_v_v16, _ixor(_v_v27, 82)), 14400), 1)) & 0xffffffffffffffff)
    _v_v35 = ((_isub(_imul((-(1092200635)), _ld_rel(_v_v7, 9792, 4)), ((((((2110566026) * (_ld_rel(_v_v7, 9792, 4))) & 0xffffffff)) & (3531259264)) & 0xffffffff))) & 0xffffffff)
    _v_v30 = (_iadd(_v_v30, 285996901)) & 0xffffffff
    _pI(_st, 40512, (_v_v30) & 0xffffffff)
    _pQ(_st, 40864, (((_v_v30) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 40528, (((_v_v30) & 0xffffffff)) & 0xffffffffffffffff)
    _v_v36 = (((((_v_v30) >> 8) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 40680, (_mem_load(_badd(_badd(_v_v16, _ixor(_v_v32, 121)), 14400), 1)) & 0xffffffffffffffff)
    _v_v32 = (_iadd(_isub((((1175369563) * (_ld_rel(_v_v7, 9644, 4))) & 0xffffffff), _iand(_imul((-(1944228170)), _ld_rel(_v_v7, 9644, 4)), 964947442)), 482473721)) & 0xffffffff
    _pQ(_st, 40608, (((_v_v32) & 0xffffffff)) & 0xffffffffffffffff)
    _pQ(_st, 40872, (((_v_v32) & 0xff)) & 0xffffffffffffffff)
    _pI(_st, 40736, (_v_v32) & 0xffffffff)
    _v_v37 = (((((_v_v32) >> 8) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 40584, (_mem_load(_badd(_badd(_v_v16, ((((((_v_v33) >> 8) & 0xff)) ^ (216)) & 0xffffffff)), 14400), 1)) & 0xffffffffffffffff)
    _v_v38 = (((((((((((284463835) * (_ld_rel(_v_v7, 8160, 4))) & 0xffffffff)) - (((((((568927670) * (_ld_rel(_v_v7, 8160, 4))) & 0xffffffff)) & (564926300)) & 0xffffffff))) & 0xffffffff)) + (282463150)) & 0xffffffff)) & 0xffffffff)
    _pI(_st, 40616, (_v_v38) & 0xffffffff)
    _pQ(_st, 40840, (((_v_v38) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 40048, (_v_v38) & 0xffffffffffffffff)
    _v_v39 = (((((_v_v38) >> 8) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 40000, (_mem_load(_badd(_badd(_v_v16, _ixor(_v_v34, 87)), 14400), 1)) & 0xffffffffffffffff)
    _v_v30 = (((((((262398309) * (_ld_rel(_v_v7, 8012, 4))) & 0xffffffff)) - (((((((524796618) * (_ld_rel(_v_v7, 8012, 4))) & 0xffffffff)) & (1436235086)) & 0xffffffff))) & 0xffffffff)) & 0xffffffff
    _v_v35 = ((_cop_apply(0, _v_v35, 1765629632)) & 0xffffffff)
    _pQ(_st, 40088, (_v_v35) & 0xffffffffffffffff)
    _pQ(_st, 40672, (((_v_v35) & 0xff)) & 0xffffffffffffffff)
    _pI(_st, 40168, (_v_v35) & 0xffffffff)
    _pQ(_st, 40384, (_mem_load(_badd(_badd(_v_v16, _ixor(_v_v36, 247)), 14400), 1)) & 0xffffffffffffffff)
    _v_v40 = ((_isub((((1541006231) * (_ld_rel(_v_v7, 444, 4))) & 0xffffffff), _iand(_imul((-(1212954834)), _ld_rel(_v_v7, 444, 4)), 4279967916))) & 0xffffffff)
    _v_v30 = (_iadd(_v_v30, 718117543)) & 0xffffffff
    _pI(_st, 40696, (_v_v30) & 0xffffffff)
    _pQ(_st, 40624, (((_v_v30) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 39920, (((_v_v30) & 0xffffffff)) & 0xffffffffffffffff)
    _v_v41 = (((((_v_v30) >> 8) & 0xff)) & 0xffffffffffffffff)
    _v_v40 = ((_cop_apply(0, _v_v40, 2139983958)) & 0xffffffff)
    _pQ(_st, 40224, (_mem_load(_badd(_badd(_v_v16, _ixor(_v_v37, 246)), 14400), 1)) & 0xffffffffffffffff)
    _pQ(_st, 40416, (_mem_load(_badd(_badd(_v_v16, ((((((_v_v40) >> 8) & 0xff)) ^ (144)) & 0xffffffff)), 14400), 1)) & 0xffffffffffffffff)
    _pI(_st, 40040, (((((((437295037) * (_ld_rel(_v_v7, 5340, 4))) & 0xffffffff)) - (((((((874590074) * (_ld_rel(_v_v7, 5340, 4))) & 0xffffffff)) & (2962304338)) & 0xffffffff))) & 0xffffffff)) & 0xffffffff)
    _v_v30 = ((((_uI(_st, 40888)[0]) + (659985279)) & 0xffffffff)) & 0xffffffff
    _pI(_st, 40208, (_v_v30) & 0xffffffff)
    _pQ(_st, 40288, (((_v_v30) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 40120, (((_v_v30) & 0xffffffff)) & 0xffffffffffffffff)
    _v_v42 = (((((_v_v30) >> 8) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 39872, (_mem_load(_badd(_badd(_v_v16, _ixor(_v_v39, 11)), 14400), 1)) & 0xffffffffffffffff)
    _v_v30 = (_iadd(_isub(_imul((-(1741275217)), _ld_rel(_v_v7, 3708, 4)), ((((((812416862) * (_ld_rel(_v_v7, 3708, 4))) & 0xffffffff)) & (4155921846)) & 0xffffffff)), 2077960923)) & 0xffffffff
    _pQ(_st, 39960, (((_v_v30) & 0xffffffff)) & 0xffffffffffffffff)
    _pQ(_st, 40800, (((_v_v30) & 0xff)) & 0xffffffffffffffff)
    _pI(_st, 40344, (_v_v30) & 0xffffffff)
    _pQ(_st, 40888, ((((_v_v30) >> 8) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 40264, (_mem_load(_badd(_badd(_v_v16, ((((((_v_v35) >> 8) & 0xff)) ^ (94)) & 0xffffffff)), 14400), 1)) & 0xffffffffffffffff)
    _v_v43 = ((_iadd(_isub(_imul((-(579876871)), _ld_rel(_v_v7, 5044, 4)), _iand(_imul((-(1159753742)), _ld_rel(_v_v7, 5044, 4)), 614174186)), 307087093)) & 0xffffffff)
    _pI(_st, 40520, (_v_v43) & 0xffffffff)
    _pQ(_st, 40856, (((_v_v43) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 40448, (_v_v43) & 0xffffffffffffffff)
    _pQ(_st, 40200, ((((_v_v43) >> 8) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 40656, (_mem_load(_badd(_badd(_v_v16, _ixor(_v_v41, 154)), 14400), 1)) & 0xffffffffffffffff)
    _v_v44 = ((_iadd(_isub(_imul((-(618608687)), _ld_rel(_v_v7, 1928, 4)), _iand(_imul((-(1237217374)), _ld_rel(_v_v7, 1928, 4)), 1002890124)), 501445062)) & 0xffffffff)
    _pQ(_st, 40376, (_v_v44) & 0xffffffffffffffff)
    _pQ(_st, 39944, (((_v_v44) & 0xff)) & 0xffffffffffffffff)
    _pI(_st, 39520, (_v_v44) & 0xffffffff)
    _pQ(_st, 39632, (_mem_load(_badd(_badd(_v_v16, _ixor(_v_v42, 147)), 14400), 1)) & 0xffffffffffffffff)
    _v_v45 = _coerce_dyn(_v_v7, 0xffffffff, False, 0x0, 0x0)
    _v_v39 = (_iadd(_isub(_imul((-(184189137)), _ld_rel(_v_v7, 3412, 4)), _iand(_imul((-(368378274)), _ld_rel(_v_v7, 3412, 4)), 3887929556)), 1943964778)) & 0xffffffff
    _pI(_st, 39312, (_v_v39) & 0xffffffff)
    _pQ(_st, 39720, (((_v_v39) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 39624, (((_v_v39) & 0xffffffff)) & 0xffffffffffffffff)
    _v_v46 = (((((_v_v39) >> 8) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 39432, (_mem_load(_badd(_badd(_v_v16, _bxor(_uQ(_st, 40888)[0], 42)), 14400), 1)) & 0xffffffffffffffff)
    _v_v39 = (_iadd(_isub((((1728781471) * (_ld_rel(_v_v7, 9348, 4))) & 0xffffffff), _iand(_imul((-(837404354)), _ld_rel(_v_v7, 9348, 4)), 2589278100)), 1294639050)) & 0xffffffff
    _pI(_st, 39416, (_v_v39) & 0xffffffff)
    _pQ(_st, 39528, (((_v_v39) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 39440, (((_v_v39) & 0xffffffff)) & 0xffffffffffffffff)
    _v_v47 = (((((_v_v39) >> 8) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 39040, (_mem_load(_badd(_badd(_v_v16, _bxor(_uQ(_st, 40200)[0], 198)), 14400), 1)) & 0xffffffffffffffff)
    _v_v39 = ((((((((((803970705) * (_ld_rel(_v_v7, 296, 4))) & 0xffffffff)) - (((((((1607941410) * (_ld_rel(_v_v7, 296, 4))) & 0xffffffff)) & (454694088)) & 0xffffffff))) & 0xffffffff)) + (227347044)) & 0xffffffff)) & 0xffffffff
    _pI(_st, 39160, (_v_v39) & 0xffffffff)
    _pQ(_st, 39464, (((_v_v39) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 39056, (((_v_v39) & 0xffffffff)) & 0xffffffffffffffff)
    _v_v48 = (((((_v_v39) >> 8) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 39480, (_mem_load(_badd(_badd(_v_v16, ((((((_v_v44) >> 8) & 0xff)) ^ (113)) & 0xffffffff)), 14400), 1)) & 0xffffffffffffffff)
    _v_v49 = ((_isub((((1317569177) * (_ld_rel(_v_v7, 7120, 4))) & 0xffffffff), _iand(_imul((-(1659828942)), _ld_rel(_v_v7, 7120, 4)), 4047292276))) & 0xffffffff)
    _pI(_st, 39296, (_v_v40) & 0xffffffff)
    _pQ(_st, 39568, (((_v_v40) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 39104, (_v_v40) & 0xffffffffffffffff)
    _v_v39 = (_iadd(_isub((((1210865861) * (_ld_rel(_v_v45, 2076, 4))) & 0xffffffff), _iand(_imul((-(1873235574)), _ld_rel(_v_v45, 2076, 4)), 3563850680)), 1781925340)) & 0xffffffff
    _pQ(_st, 39384, (((_v_v39) & 0xffffffff)) & 0xffffffffffffffff)
    _pQ(_st, 39336, (((_v_v39) & 0xff)) & 0xffffffffffffffff)
    _st_st4i(6304, 39048, _v_v39)
    _v_v50 = (((((_v_v39) >> 8) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 39496, (_mem_load(_badd(_badd(_v_v16, _ixor(_v_v46, 140)), 14400), 1)) & 0xffffffffffffffff)
    _v_v51 = ((_iadd(_isub(_imul((-(133375105)), _ld_rel(_v_v45, 4896, 4)), _iand(_imul((-(266750210)), _ld_rel(_v_v45, 4896, 4)), 3074463848)), 1537231924)) & 0xffffffff)
    _pI(_st, 39184, (_v_v51) & 0xffffffff)
    _pQ(_st, 39576, (((_v_v51) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 39072, (_v_v51) & 0xffffffffffffffff)
    _v_v52 = (((((_v_v51) >> 8) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 39592, (_mem_load(_badd(_badd(_v_v16, _ixor(_v_v47, 159)), 14400), 1)) & 0xffffffffffffffff)
    _v_v53 = ((_iadd(_isub(_imul((-(276370151)), _ld_rel(_v_v45, 6380, 4)), _iand(_imul((-(552740302)), _ld_rel(_v_v45, 6380, 4)), 1831644038)), 915822019)) & 0xffffffff)
    _pQ(_st, 39240, (_v_v53) & 0xffffffffffffffff)
    _pQ(_st, 39608, (((_v_v53) & 0xff)) & 0xffffffffffffffff)
    _pI(_st, 39408, (_v_v53) & 0xffffffff)
    _v_v54 = (((((_v_v53) >> 8) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 39264, (_mem_load(_badd(_badd(_v_v16, _ixor(_v_v48, 10)), 14400), 1)) & 0xffffffffffffffff)
    _v_v55 = ((_iadd(_isub((((1275919933) * (_ld_rel(_v_v45, 7864, 4))) & 0xffffffff), _iand(_imul((-(1743127430)), _ld_rel(_v_v45, 7864, 4)), 2992521078)), 1496260539)) & 0xffffffff)
    _pI(_st, 39544, (_v_v55) & 0xffffffff)
    _pQ(_st, 39584, (((_v_v55) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 39360, (_v_v55) & 0xffffffffffffffff)
    _v_v56 = (((((_v_v55) >> 8) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 39168, (_mem_load(_badd(_badd(_v_v16, _ixor(_v_v50, 5)), 14400), 1)) & 0xffffffffffffffff)
    _v_v57 = ((_iadd(_isub(_imul((-(1265619975)), _ld_rel(_v_v45, 6232, 4)), ((((((1763727346) * (_ld_rel(_v_v45, 6232, 4))) & 0xffffffff)) & (2723664692)) & 0xffffffff)), 1361832346)) & 0xffffffff)
    _pQ(_st, 39232, (_mem_load(_badd(_badd(_v_v16, _ixor(_v_v52, 76)), 14400), 1)) & 0xffffffffffffffff)
    _pQ(_st, 39208, (_v_v57) & 0xffffffffffffffff)
    _pQ(_st, 39392, (((_v_v57) & 0xff)) & 0xffffffffffffffff)
    _v_v58 = (((((_v_v57) >> 8) & 0xff)) & 0xffffffffffffffff)
    _pI(_st, 39200, (_v_v57) & 0xffffffff)
    _v_v59 = ((_iadd(_isub(_imul((-(44753161)), _ld_rel(_v_v45, 148, 4)), _iand(_imul((-(89506322)), _ld_rel(_v_v45, 148, 4)), 2593047994)), 1296523997)) & 0xffffffff)
    _pI(_st, 39400, (_v_v59) & 0xffffffff)
    _pQ(_st, 40888, (((_v_v59) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 39368, (_v_v59) & 0xffffffffffffffff)
    _v_v60 = (((((_v_v59) >> 8) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 39448, (_mem_load(_badd(_badd(_v_v16, _ixor(_v_v54, 85)), 14400), 1)) & 0xffffffffffffffff)
    _v_v61 = ((_iadd(_isub(_imul((-(1461935321)), _ld_rel(_v_v45, 3264, 4)), ((((((1371096654) * (_ld_rel(_v_v45, 3264, 4))) & 0xffffffff)) & (1822342696)) & 0xffffffff)), 911171348)) & 0xffffffff)
    _pQ(_st, 39488, (((_v_v61) & 0xff)) & 0xffffffffffffffff)
    _pI(_st, 39256, (_v_v61) & 0xffffffff)
    _pQ(_st, 39320, (_v_v61) & 0xffffffffffffffff)
    _v_v62 = (((((_v_v61) >> 8) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 39424, (_mem_load(_badd(_badd(_v_v16, _ixor(_v_v58, 233)), 14400), 1)) & 0xffffffffffffffff)
    _v_v63 = ((_isub(_imul((-(2114651571)), _ld_rel(_v_v45, 4600, 4)), ((((((65664154) * (_ld_rel(_v_v45, 4600, 4))) & 0xffffffff)) & (2855671206)) & 0xffffffff))) & 0xffffffff)
    _pQ(_st, 39328, (_mem_load(_badd(_badd(_v_v16, _ixor(_v_v56, 31)), 14400), 1)) & 0xffffffffffffffff)
    _v_v63 = ((_cop_apply(0, _v_v63, 1427835603)) & 0xffffffff)
    _pQ(_st, 40200, (_v_v63) & 0xffffffffffffffff)
    _pQ(_st, 39832, ((((_v_v63) >> 8) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 39672, (((_v_v63) & 0xff)) & 0xffffffffffffffff)
    _pI(_st, 39224, (_v_v63) & 0xffffffff)
    _v_v54 = ((((((((((1004996251) * (_ld_rel(_v_v45, 3116, 4))) & 0xffffffff)) - (((((((2009992502) * (_ld_rel(_v_v45, 3116, 4))) & 0xffffffff)) & (428198782)) & 0xffffffff))) & 0xffffffff)) + (214099391)) & 0xffffffff)) & 0xffffffff
    _st_st8i(6320, 39064, _mem_load(_badd(_badd(_v_v16, _ixor(_v_v60, 98)), 14400), 1))
    _pI(_st, 39288, (_v_v54) & 0xffffffff)
    _pQ(_st, 39648, ((((_v_v54) >> 8) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 39864, (((_v_v54) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 40184, (((_v_v54) & 0xffffffff)) & 0xffffffffffffffff)
    _v_v56 = (_iadd(_isub(_imul((-(1720779217)), _ld_rel(_v_v45, 9200, 4)), ((((((853408862) * (_ld_rel(_v_v45, 9200, 4))) & 0xffffffff)) & (334400554)) & 0xffffffff)), 167200277)) & 0xffffffff
    _pQ(_st, 39016, (_mem_load(_badd(_badd(_v_v16, _ixor(_v_v62, 95)), 14400), 1)) & 0xffffffffffffffff)
    _pQ(_st, 40032, (((_v_v56) & 0xffffffff)) & 0xffffffffffffffff)
    _pQ(_st, 39680, ((((_v_v56) >> 8) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 39640, (((_v_v56) & 0xff)) & 0xffffffffffffffff)
    _pI(_st, 39272, (_v_v56) & 0xffffffff)
    _v_v60 = (((((((962631267) * (_mem_load(_v_v45, 4))) & 0xffffffff)) - (((((((1925262534) * (_mem_load(_v_v45, 4))) & 0xffffffff)) & (4027184584)) & 0xffffffff))) & 0xffffffff)) & 0xffffffff
    _pI(_st, 39280, (_isub(_v_v60, 1686060828)) & 0xffffffff)
    _v_v64 = ((((_iadd(_v_v60, 2013592292)) & 0xffffffff)) & 0xffffffffffffffff)
    _pQ(_st, 40072, (_v_v64) & 0xffffffffffffffff)
    _pI(_st, 39248, (_v_v64) & 0xffffffff)
    _pQ(_st, 39656, ((((_v_v64) >> 8) & 0xff)) & 0xffffffffffffffff)
    _v_v60 = (_iadd(_isub((((1653074737) * (_ld_rel(_v_v45, 1780, 4))) & 0xffffffff), _iand(_imul((-(988817822)), _ld_rel(_v_v45, 1780, 4)), 3650051008)), 1825025504)) & 0xffffffff
    _pQ(_st, 40080, (((_v_v60) & 0xffffffff)) & 0xffffffffffffffff)
    _pQ(_st, 39704, (((_v_v60) & 0xff)) & 0xffffffffffffffff)
    _pI(_st, 39304, (_v_v60) & 0xffffffff)
    _pQ(_st, 39824, ((((_v_v60) >> 8) & 0xff)) & 0xffffffffffffffff)
    _v_v64 = (_iadd(_isub((((1557789019) * (_ld_rel(_v_v45, 7716, 4))) & 0xffffffff), _iand(_imul((-(1179389258)), _ld_rel(_v_v45, 7716, 4)), 754262386)), 377131193)) & 0xffffffff
    _pI(_st, 39176, (_v_v64) & 0xffffffff)
    _pQ(_st, 39808, (((_v_v64) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 40192, (((_v_v64) & 0xffffffff)) & 0xffffffffffffffff)
    _pQ(_st, 39800, ((((_v_v64) >> 8) & 0xff)) & 0xffffffffffffffff)
    _v_v60 = (_ior((((((((_st[40136]) ^ (64)) & 0xffffffff)) & 0xff)) >> ((4) & 63)), (((16) * ((((_st[40136]) ^ (13)) & 0xffffffff))) & 0xffffffff))) & 0xff
    _v_v64 = (_iadd(_isub(_imul((-(801966179)), _ld_rel(_v_v45, 4748, 4)), _iand(_imul((-(1603932358)), _ld_rel(_v_v45, 4748, 4)), 2046549212)), 1023274606)) & 0xffffffff
    _pQ(_st, 40256, (((_v_v64) & 0xffffffff)) & 0xffffffffffffffff)
    _pQ(_st, 39712, (((_v_v64) & 0xff)) & 0xffffffffffffffff)
    _pI(_st, 39192, (_v_v64) & 0xffffffff)
    _pQ(_st, 39840, ((((_v_v64) >> 8) & 0xff)) & 0xffffffffffffffff)
    _v_v64 = (_ld_rel(_v_v45, 9496, 4)) & 0xffffffff
    _pQ(_st, 38920, (((_rotl8(_v_v60, 4)) & 0xff)) & 0xffffffffffffffff)
    _v_v64 = (_iadd(_isub(_imul((-(1856618053)), _v_v64), _iand(_imul(581731190, _v_v64), 3927725116)), 1963862558)) & 0xffffffff
    _pI(_st, 40136, (_v_v64) & 0xffffffff)
    _pQ(_st, 39816, (((_v_v64) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 40272, (((_v_v64) & 0xffffffff)) & 0xffffffffffffffff)
    _pQ(_st, 39856, ((((_v_v64) >> 8) & 0xff)) & 0xffffffffffffffff)
    _v_v60 = (_iadd(_isub(_imul((-(1353194411)), _ld_rel(_v_v45, 3560, 4)), ((((((1588578474) * (_ld_rel(_v_v45, 3560, 4))) & 0xffffffff)) & (3050507908)) & 0xffffffff)), 1525253954)) & 0xffffffff
    _pQ(_st, 39032, (((_v_v60) & 0xffffffff)) & 0xffffffffffffffff)
    _pQ(_st, 39008, (((_v_v60) & 0xffffffff)) & 0xffffffffffffffff)
    _pQ(_st, 39912, (((_v_v60) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 39984, (((_v_v60) & 0xffffffff)) & 0xffffffffffffffff)
    _pQ(_st, 40176, ((((_v_v60) >> 8) & 0xff)) & 0xffffffffffffffff)
    _v_v64 = (_iadd(_isub((((1288344703) * (_ld_rel(_v_v45, 6528, 4))) & 0xffffffff), _iand(_imul((-(1718277890)), _ld_rel(_v_v45, 6528, 4)), 108688632)), 54344316)) & 0xffffffff
    _pI(_st, 39000, (_v_v64) & 0xffffffff)
    _pQ(_st, 40216, (((_v_v64) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 40112, (((_v_v64) & 0xffffffff)) & 0xffffffffffffffff)
    _pQ(_st, 40128, ((((_v_v64) >> 8) & 0xff)) & 0xffffffffffffffff)
    _v_v64 = (_iadd(_isub(_imul((-(1295896281)), _ld_rel(_v_v45, 10088, 4)), ((((((1703174734) * (_ld_rel(_v_v45, 10088, 4))) & 0xffffffff)) & (843559918)) & 0xffffffff)), 421779959)) & 0xffffffff
    _pQ(_st, 40104, (((_v_v64) & 0xffffffff)) & 0xffffffffffffffff)
    _pQ(_st, 40152, (((_v_v64) & 0xff)) & 0xffffffffffffffff)
    _pI(_st, 38992, (_v_v64) & 0xffffffff)
    _pQ(_st, 40096, ((((_v_v64) >> 8) & 0xff)) & 0xffffffffffffffff)
    _v_v60 = (_iadd(_isub(_imul((-(1113478321)), _ld_rel(_v_v45, 592, 4)), ((((((2068010654) * (_ld_rel(_v_v45, 592, 4))) & 0xffffffff)) & (1012672508)) & 0xffffffff)), 506336254)) & 0xffffffff
    _pI(_st, 38960, (_v_v60) & 0xffffffff)
    _pQ(_st, 40056, (((_v_v60) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 39992, (((_v_v60) & 0xffffffff)) & 0xffffffffffffffff)
    _pQ(_st, 40160, ((((_v_v60) >> 8) & 0xff)) & 0xffffffffffffffff)
    _pI(_st, 38928, (_isub(_imul((-(1286280475)), _ld_rel(_v_v45, 2372, 4)), ((((((1722406346) * (_ld_rel(_v_v45, 2372, 4))) & 0xffffffff)) & (632948470)) & 0xffffffff))) & 0xffffffff)
    _v_v64 = ((((_uI(_st, 40040)[0]) + (1481152169)) & 0xffffffff)) & 0xffffffff
    _pI(_st, 38976, (_v_v64) & 0xffffffff)
    _pQ(_st, 40064, (((_v_v64) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 40040, (((_v_v64) & 0xffffffff)) & 0xffffffffffffffff)
    _pQ(_st, 39936, ((((_v_v64) >> 8) & 0xff)) & 0xffffffffffffffff)
    _pI(_st, 39688, (((((((583481243) * (_ld_rel(_v_v45, 8308, 4))) & 0xffffffff)) - (((((((1166962486) * (_ld_rel(_v_v45, 8308, 4))) & 0xffffffff)) & (136551524)) & 0xffffffff))) & 0xffffffff)) & 0xffffffff)
    _v_v60 = ((((_mem_load(_badd(_badd(_v_v16, ((((((_uQ(_st, 40016)[0]) >> 24) & 0xff)) ^ (106)) & 0xffffffff)), 14400), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _pQ(_st, 40016, ((((((_v_v60) & 0xffffffff)) - (((((((2) * (((_v_v60) & 0xffff))) & 0xffffffff)) & (266)) & 0xffffffff))) & 0xffffffff)) & 0xffffffffffffffff)
    _v_v60 = ((((_mem_load(_badd(_badd(_v_v16, ((((((_uQ(_st, 40008)[0]) >> 24) & 0xff)) ^ (82)) & 0xffffffff)), 14400), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _v_v58 = ((((_mem_load(_badd(_badd(_v_v16, ((((((((_uI(_st, 40232)[0]) >> 16) & 0xff)) & 0xff)) ^ (28)) & 0xffffffff)), 14400), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _pI(_st, 40232, ((((_v_v49) + (2023646138)) & 0xffffffff)) & 0xffffffff)
    _pQ(_st, 39896, ((((((_v_v49) - (70)) & 0xffffffff)) & 0xff)) & 0xffffffffffffffff)
    _v_v65 = (((((_v_v49) + (2023646138)) & 0xffffffff)) & 0xffffffffffffffff)
    _pQ(_st, 39904, (_v_v65) & 0xffffffffffffffff)
    _pQ(_st, 39792, ((((_v_v65) >> 8) & 0xff)) & 0xffffffffffffffff)
    _pI(_st, 40008, (((((((441001525) * (_ld_rel(_v_v45, 5488, 4))) & 0xffffffff)) - (((((((882003050) * (_ld_rel(_v_v45, 5488, 4))) & 0xffffffff)) & (2831721408)) & 0xffffffff))) & 0xffffffff)) & 0xffffffff)
    _v_v65 = ((((_mem_load(_badd(_badd(_v_v16, ((((((_uQ(_st, 40336)[0]) >> 24) & 0xff)) ^ (8)) & 0xffffffff)), 14400), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _v_v62 = ((((_mem_load(_badd(_badd(_v_v16, ((((((_uQ(_st, 40240)[0]) >> 24) & 0xff)) ^ (8)) & 0xffffffff)), 14400), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _pQ(_st, 40240, ((((((_v_v62) & 0xffffffff)) - (((((((2) * (((_v_v62) & 0xff))) & 0xffffffff)) & (86)) & 0xffffffff))) & 0xffffffff)) & 0xffffffffffffffff)
    _v_v37 = (((((((_mem_load(_badd(_badd(_v_v16, ((((((_ld_st8(7568, 40312)) >> 24) & 0xff)) ^ (7)) & 0xffffffff)), 14400), 1)) ^ (77)) & 0xffffffff)) - ((((2) * (((((((_mem_load(_badd(_badd(_v_v16, ((((((_ld_st8(7568, 40312)) >> 24) & 0xff)) ^ (7)) & 0xffffffff)), 14400), 1)) ^ (77)) & 0xffffffff)) & (97)) & 0xffffffff))) & 0xffffffff))) & 0xffffffff)) & 0xffffffff
    _v_v62 = ((((_mem_load(_badd(_badd(_v_v16, ((((((_uQ(_st, 40144)[0]) >> 24) & 0xff)) ^ (38)) & 0xffffffff)), 14400), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _pQ(_st, 40336, ((((((_v_v62) & 0xffffffff)) - (((((((2) * (((_v_v62) & 0xff))) & 0xffffffff)) & (36)) & 0xffffffff))) & 0xffffffff)) & 0xffffffffffffffff)
    _v_v66 = ((((((((_uQ(_st, 40296)[0]) >> 24) & 0xff)) ^ (82)) & 0xffffffff)) & 0xffffffffffffffff)
    _st_st_any(7568, 40312, 8, _v_a6)
    _v_v67 = _cs32((((_mem_load(_badd(_badd(_v_v16, _v_v66), 14400), 1)) ^ (77)) & 0xffffffff))
    _v_v66 = ((((_mem_load(_badd(_badd(_v_v16, ((((((((_uI(_st, 40368)[0]) >> 16) & 0xff)) & 0xff)) ^ (180)) & 0xffffffff)), 14400), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _v_v68 = _cs32((((_mem_load(_badd(_badd(_v_v16, ((((((((_uI(_st, 40304)[0]) >> 16) & 0xff)) & 0xff)) ^ (113)) & 0xffffffff)), 14400), 1)) ^ (77)) & 0xffffffff))
    _v_v65 = (_ixor(_isub((((((((_v_v65) & 0xffffffff)) - (((((((2) * (((_v_v65) & 0xffff))) & 0xffffffff)) & (414)) & 0xffffffff))) & 0xffffffff)) << ((16) & 63)), 1529937920), 2765029376)) & 0xffffffff
    _v_v66 = (_ixor(_isub((((((((_v_v66) & 0xffffffff)) - (((((((2) * (((_v_v66) & 0xffff))) & 0xffffffff)) & (318)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 951083264), 3343884032)) & 0xffffffff
    _v_v66 = (_ior(_ixor(_iadd(_isub(_v_v65, _iand(_imul(2, _v_v65), 3013869568)), 1506998772), 1506998772), _ixor(_iadd(_isub(_v_v66, _iand(_imul(2, _v_v66), 3940170752)), 1970085394), 1970085394))) & 0xffffffff
    _v_v65 = (_iadd(_isub(_v_v66, _iand(_imul(2, _v_v66), 3420726362)), 1710363181)) & 0xffffffff
    _v_v62 = ((((_mem_load(_badd(_badd(_v_v16, ((((((_uQ(_st, 40120)[0]) >> 24) & 0xff)) ^ (39)) & 0xffffffff)), 14400), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _pQ(_st, 40368, ((((((_v_v62) & 0xffffffff)) - (((((((2) * (((_v_v62) & 0xffff))) & 0xffffffff)) & (442)) & 0xffffffff))) & 0xffffffff)) & 0xffffffffffffffff)
    _v_v60 = (_ixor(_iadd((((((((_v_v60) & 0xffffffff)) - (((((((2) * (((_v_v60) & 0xffff))) & 0xffffffff)) & (306)) & 0xffffffff))) & 0xffffffff)) << ((16) & 63)), 1956184064), 1956184064)) & 0xffffffff
    _v_v58 = (_ixor(_iadd((((((((_v_v58) & 0xffffffff)) - (((((((2) * (((_v_v58) & 0xff))) & 0xffffffff)) & (40)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 114824192), 114824192)) & 0xffffffff
    _v_v66 = (_ior(_ixor(_iadd(_isub(_v_v60, _iand(_imul(2, _v_v60), 4273864704)), 2136986129), 2136986129), _ixor(_iadd(_isub(_v_v58, _iand(_imul(2, _v_v58), 710470656)), 355235386), 355235386))) & 0xffffffff
    _v_v60 = (_iadd(_isub(_v_v66, _iand(_imul(2, _v_v66), 1810107998)), 905053999)) & 0xffffffff
    _v_v69 = _coerce_dyn(_v_v16, 0xffffffffffffffff, False, 0x0, 0x0)
    _v_v62 = ((((_mem_load(_badd(_badd(_v_v16, ((((((((_uI(_st, 40280)[0]) >> 16) & 0xff)) & 0xff)) ^ (121)) & 0xffffffff)), 14400), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _pQ(_st, 40304, ((((((_v_v62) & 0xffffffff)) - (((((((2) * (((_v_v62) & 0xffff))) & 0xffffffff)) & (384)) & 0xffffffff))) & 0xffffffff)) & 0xffffffffffffffff)
    _v_v62 = ((((_mem_load(_badd(_badd(_v_v16, ((((((_uQ(_st, 40320)[0]) >> 24) & 0xff)) ^ (106)) & 0xffffffff)), 14400), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _pQ(_st, 40280, ((((((_v_v62) & 0xffffffff)) - (((((((2) * (((_v_v62) & 0xff))) & 0xffffffff)) & (22)) & 0xffffffff))) & 0xffffffff)) & 0xffffffffffffffff)
    _v_v66 = (((((((_mem_load(_badd(_badd(_v_v16, ((((((((_uI(_st, 40816)[0]) >> 16) & 0xff)) & 0xff)) ^ (87)) & 0xffffffff)), 14400), 1)) ^ (77)) & 0xffffffff)) - ((((2) * (((((((_mem_load(_badd(_badd(_v_v16, ((((((((_uI(_st, 40816)[0]) >> 16) & 0xff)) & 0xff)) ^ (87)) & 0xffffffff)), 14400), 1)) ^ (77)) & 0xffffffff)) & (95)) & 0xffffffff))) & 0xffffffff))) & 0xffffffff)) & 0xffffffff
    _v_v70 = ((_ixor(_isub((((((_v_v68) - (((((((2) * (((_v_v68) & 0xff))) & 0xffffffff)) & (44)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 1412884992), 2882082304)) & 0xffffffff)
    _v_v58 = (_ior(_ixor(_iadd(_isub(_ixor(_isub(((((_v_v37) & 0xffffffff)) << ((16) & 63)), 27197440), 4267769856), _iand(_imul(2, _ixor(_isub(((((_v_v37) & 0xffffffff)) << ((16) & 63)), 27197440), 4267769856)), 335282176)), 167703390), 167703390), (((((((((_v_v70) - (((((((2) * (_v_v70)) & 0xffffffff)) & (2343122944)) & 0xffffffff))) & 0xffffffff)) + (1171561633)) & 0xffffffff)) ^ (1171561633)) & 0xffffffff))) & 0xffffffff
    _v_v71 = _cs32((((_mem_load(_badd(_badd(_v_v16, ((((((_uQ(_st, 40424)[0]) >> 24) & 0xff)) ^ (21)) & 0xffffffff)), 14400), 1)) ^ (77)) & 0xffffffff))
    _pI(_st, 40816, (_isub(_imul((-(1479744399)), _ld_rel(_v_v45, 1632, 4)), ((((((1335478498) * (_ld_rel(_v_v45, 1632, 4))) & 0xffffffff)) & (528220650)) & 0xffffffff))) & 0xffffffff)
    _v_v62 = (_ior(_ixor(_v_v60, 905053999), ((((((((((((_v_v29) ^ (77)) & 0xffffffff)) - (((((((2) * ((((((_v_v29) & 0xff)) ^ (77)) & 0xffffffff))) & 0xffffffff)) & (42)) & 0xffffffff))) & 0xffffffff)) + (180271637)) & 0xffffffff)) ^ (180271637)) & 0xffffffff))) & 0xffffffff
    _v_v62 = (_ixor(_isub((((((((_v_v62) & 0xffffffff)) - (((((((2) * (((_v_v62) & 0xffffffff))) & 0xffffffff)) & (1712222)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 1928319232), 2366648064)) & 0xffffffff
    _pI(_st, 40424, (_iadd(_isub(_v_v62, _iand(_imul(2, _v_v62), 4238598656)), 2119299525)) & 0xffffffff)
    _v_v72 = _cs32((((_mem_load(_badd(_badd(_v_v69, ((((((((_uI(_st, 40360)[0]) >> 16) & 0xff)) & 0xff)) ^ (83)) & 0xffffffff)), 14400), 1)) ^ (77)) & 0xffffffff))
    _v_v62 = (_ior(_ixor(_v_v65, 1710363181), ((((((((((((_v_v22) ^ (77)) & 0xffffffff)) - (((((((2) * ((((((_v_v22) & 0xff)) ^ (77)) & 0xffffffff))) & 0xffffffff)) & (32)) & 0xffffffff))) & 0xffffffff)) + (654574864)) & 0xffffffff)) ^ (654574864)) & 0xffffffff))) & 0xffffffff
    _v_v73 = _cs32((((_mem_load(_badd(_badd(_v_v69, ((((((_uQ(_st, 40400)[0]) >> 24) & 0xff)) ^ (16)) & 0xffffffff)), 14400), 1)) ^ (77)) & 0xffffffff))
    _v_v60 = ((((_mem_load(_badd(_badd(_v_v69, ((((((_uQ(_st, 39960)[0]) >> 24) & 0xff)) ^ (123)) & 0xffffffff)), 14400), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _pQ(_st, 40400, ((((((_v_v60) & 0xffffffff)) - (((((((2) * (((_v_v60) & 0xffff))) & 0xffffffff)) & (472)) & 0xffffffff))) & 0xffffffff)) & 0xffffffffffffffff)
    _v_v74 = _cs32((((_mem_load(_badd(_badd(_v_v69, ((((((_uQ(_st, 39888)[0]) >> 24) & 0xff)) ^ (113)) & 0xffffffff)), 14400), 1)) ^ (77)) & 0xffffffff))
    _v_v60 = (_ior(_ixor(_iadd(_isub(_v_v58, _iand(_imul(2, _v_v58), 2088381104)), 1044190552), 1044190552), _ixor(_iadd(_isub(_bxor(_uQ(_st, 40552)[0], 77), ((((((2) * ((((_cast_dyn(_uQ(_st, 40552)[0], 1, 0xff, False, 0x80, 0x100)) ^ (77)) & 0xffffffff))) & 0xffffffff)) & (42)) & 0xffffffff)), 24945685), 24945685))) & 0xffffffff
    _v_v45 = _lo_assign(_v_v45, (((_mem_load(_badd(_badd(_v_v69, ((((((((_uI(_st, 40408)[0]) >> 16) & 0xff)) & 0xff)) ^ (133)) & 0xffffffff)), 14400), 1)) ^ (77)) & 0xffffffff), 0, False, 0)
    _v_v65 = ((((_mem_load(_badd(_badd(_v_v69, ((((((((_uI(_st, 40432)[0]) >> 16) & 0xff)) & 0xff)) ^ (252)) & 0xffffffff)), 14400), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _v_v37 = ((((_mem_load(_badd(_badd(_v_v69, ((((((((_uI(_st, 40392)[0]) >> 16) & 0xff)) & 0xff)) ^ (192)) & 0xffffffff)), 14400), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _v_v75 = _cs32(_ixor(_iadd((((((_v_v67) - (((((((2) * (((_v_v67) & 0xffff))) & 0xffffffff)) & (440)) & 0xffffffff))) & 0xffffffff)) << ((16) & 63)), 1356595200), 1356595200))
    _v_v66 = (_ior((((((((((_v_v75) - (((((((2) * (_v_v75)) & 0xffffffff)) & (1570766848)) & 0xffffffff))) & 0xffffffff)) + (785386540)) & 0xffffffff)) ^ (785386540)) & 0xffffffff), _ixor(_iadd(_isub(_ixor(_iadd(((((_v_v66) & 0xffffffff)) << ((8) & 63)), 420896512), 420896512), _iand(_imul(2, _ixor(_iadd(((((_v_v66) & 0xffffffff)) << ((8) & 63)), 420896512), 420896512)), 3565883904)), 1782942161), 1782942161))) & 0xffffffff
    _v_v76 = _cs32(_ior(_ixor(_iadd(_isub(_v_v66, _iand(_imul(2, _v_v66), 778682108)), 389341054), 389341054), _ixor(_iadd(_isub(_bxor(_uQ(_st, 39696)[0], 77), (((2) * (((((((_cast_dyn(_uQ(_st, 39696)[0], 1, 0xff, False, 0x80, 0x100)) ^ (77)) & 0xffffffff)) & (101)) & 0xffffffff))) & 0xffffffff)), 1456779365), 1456779365)))
    _v_v66 = ((((_mem_load(_badd(_badd(_v_v69, ((((((((_uI(_st, 40352)[0]) >> 16) & 0xff)) & 0xff)) ^ (98)) & 0xffffffff)), 14400), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _v_v60 = (_ixor(_isub((((((((_v_v60) & 0xffffffff)) - (((((((2) * (((_v_v60) & 0xffffffff))) & 0xffffffff)) & (13922830)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 365361408), 3929605888)) & 0xffffffff
    _pI(_st, 40352, (_iadd(_isub(_v_v60, _iand(_imul(2, _v_v60), 4196881920)), 2098441178)) & 0xffffffff)
    _v_v69 = _lo_assign(_v_v69, (((_mem_load(_badd(_badd(_v_v69, ((((((_uQ(_st, 40528)[0]) >> 24) & 0xff)) ^ (17)) & 0xffffffff)), 14400), 1)) ^ (77)) & 0xffffffff), 0, True, 0)
    _v_v77 = (((((_uI(_st, 39688)[0]) + (68275762)) & 0xffffffff)) & 0xffffffff)
    _pQ(_st, 39960, (_v_v77) & 0xffffffffffffffff)
    _pQ(_st, 39688, (((_v_v77) & 0xff)) & 0xffffffffffffffff)
    _pI(_st, 40392, (_v_v77) & 0xffffffff)
    _pQ(_st, 39696, ((((_v_v77) >> 8) & 0xff)) & 0xffffffffffffffff)
    _v_v78 = _coerce_dyn(_ld_st8(7960, 40704), 0xffffffffffffffff, False, 0x0, 0x0)
    _v_v60 = (_iadd(_isub(_imul((-(1909391625)), _ld_rel(_v_v78, 6972, 4)), ((((((476184046) * (_ld_rel(_v_v78, 6972, 4))) & 0xffffffff)) & (3130203540)) & 0xffffffff)), 1565101770)) & 0xffffffff
    _pQ(_st, 39888, (((_v_v60) & 0xffffffff)) & 0xffffffffffffffff)
    _pQ(_st, 39664, (((_v_v60) & 0xff)) & 0xffffffffffffffff)
    _pI(_st, 40408, (_v_v60) & 0xffffffff)
    _pQ(_st, 39560, ((((_v_v60) >> 8) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 40120, (_isub((((1287538251) * (_ld_rel(_v_v78, 888, 4))) & 0xffffffff), _iand(_imul((-(1719890794)), _ld_rel(_v_v78, 888, 4)), 1491746440))) & 0xffffffffffffffff)
    _v_v79 = _cs32(_ixor(_iadd((((((_v_v71) - (((((((2) * (((_v_v71) & 0xffff))) & 0xffffffff)) & (392)) & 0xffffffff))) & 0xffffffff)) << ((16) & 63)), 2009333760), 2009333760))
    _v_v65 = (_ixor(_isub((((((((_v_v65) & 0xffffffff)) - (((((((2) * (((_v_v65) & 0xffff))) & 0xffffffff)) & (446)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 558899456), 3736067840)) & 0xffffffff
    _v_v65 = (_ior((((((((((_v_v79) - (((((((2) * (_v_v79)) & 0xffffffff)) & (428736512)) & 0xffffffff))) & 0xffffffff)) + (214406510)) & 0xffffffff)) ^ (214406510)) & 0xffffffff), _ixor(_iadd(_isub(_v_v65, _iand(_imul(2, _v_v65), 3913971712)), 1956986042), 1956986042))) & 0xffffffff
    _pI(_st, 40528, (_iadd(_isub(_v_v65, _iand(_imul(2, _v_v65), 91760946)), 45880473)) & 0xffffffff)
    _v_v62 = (_ixor(_iadd((((((((_v_v62) & 0xffffffff)) - (((((((2) * (((_v_v62) & 0xffffffff))) & 0xffffffff)) & (5807996)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 743423488), 743423488)) & 0xffffffff
    _v_v65 = (_iadd(_isub(_v_v62, _iand(_imul(2, _v_v62), 431318528)), 215659280)) & 0xffffffff
    _v_v80 = _coerce_dyn(_ld_st8(8152, 40896), 0xff, False, 0x0, 0x0)
    _v_v60 = (((((((_ld_rel(_v_v80, 1 * int((((((((((_uQ(_st, 40088)[0]) >> 24) & 0xff)) ^ (105)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff)) - ((((2) * (((((((_ld_rel(_v_v80, 1 * int((((((((((_uQ(_st, 40088)[0]) >> 24) & 0xff)) ^ (105)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff)) & (92)) & 0xffffffff))) & 0xffffffff))) & 0xffffffff)) & 0xffffffff
    _v_v62 = (((((((_ld_rel(_v_v80, 1 * int((((((((((((_uI(_st, 40512)[0]) >> 16) & 0xff)) & 0xff)) ^ (11)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff)) - ((((2) * (((((((_ld_rel(_v_v80, 1 * int((((((((((((_uI(_st, 40512)[0]) >> 16) & 0xff)) & 0xff)) ^ (11)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff)) & (69)) & 0xffffffff))) & 0xffffffff))) & 0xffffffff)) & 0xffffffff
    _v_v78 = _lo_assign(_v_v78, _ixor(_iadd(((_cast_dyn(_uQ(_st, 40240)[0], 4, 0xffffffff, False, 0x80000000, 0x100000000)) << ((16) & 63)), 1529544704), 1529544704), 0, True, 0)
    _v_v37 = (_ixor(_isub((((((((_v_v37) & 0xffffffff)) - (((((((2) * (((_v_v37) & 0xffff))) & 0xffffffff)) & (322)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 628711168), 3666256128)) & 0xffffffff
    _v_v78 = _lo_assign(_v_v78, _ior(_bxor(_badd(_bsub(_v_v78, _iand(_bmul(2, _v_v78), 275120128)), 137569929), 137569929), _ixor(_iadd(_isub(_v_v37, _iand(_imul(2, _v_v37), 907571200)), 453785802), 453785802)), 0, True, 0)
    _v_v81 = _coerce_dyn(_v_v80, 0xff, False, 0x0, 0x0)
    _v_v80 = _lo_assign(_v_v80, (((_ld_rel(_v_v80, 1 * int(_iadd(_bxor(_uQ(_st, 40544)[0], 128), 14400)), 1)) ^ (77)) & 0xffffffff), 0, False, 0)
    _v_v80 = _lo_assign(_v_v80, _ior(_ixor(_v_v65, 215659280), (((((((((_cast_dyn(_v_v80, 4, 0xffffffff, False, 0x80000000, 0x100000000)) - (((((((2) * (_cast_dyn(_v_v80, 2, 0xffff, False, 0x8000, 0x10000))) & 0xffffffff)) & (308)) & 0xffffffff))) & 0xffffffff)) + (801426074)) & 0xffffffff)) ^ (801426074)) & 0xffffffff)), 0, False, 0)
    _pI(_st, 39552, (((((((_cast_dyn(_v_v80, 4, 0xffffffff, False, 0x80000000, 0x100000000)) - (((((((2) * (_cast_dyn(_v_v80, 4, 0xffffffff, False, 0x80000000, 0x100000000))) & 0xffffffff)) & (354127312)) & 0xffffffff))) & 0xffffffff)) + (177063656)) & 0xffffffff)) & 0xffffffff)
    _v_v80 = _lo_assign(_v_v80, _ixor(_isub(((_cast_dyn(_uQ(_st, 40280)[0], 4, 0xffffffff, False, 0x80000000, 0x100000000)) << ((16) & 63)), 2113208320), 2181758976), 0, False, 0)
    _v_v82 = ((_ixor(_isub((((((_v_v72) - (((((((2) * (((_v_v72) & 0xff))) & 0xffffffff)) & (112)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 885704704), 3409262592)) & 0xffffffff)
    _v_v80 = _lo_assign(_v_v80, ((((((((((((_cast_dyn(_v_v80, 4, 0xffffffff, False, 0x80000000, 0x100000000)) - (((((((2) * (_cast_dyn(_v_v80, 4, 0xffffffff, False, 0x80000000, 0x100000000))) & 0xffffffff)) & (2325610496)) & 0xffffffff))) & 0xffffffff)) + (1162811583)) & 0xffffffff)) ^ (1162811583)) & 0xffffffff)) | ((((((((((_v_v82) - (((((((2) * (_v_v82)) & 0xffffffff)) & (442600960)) & 0xffffffff))) & 0xffffffff)) + (221300606)) & 0xffffffff)) ^ (221300606)) & 0xffffffff))) & 0xffffffff), 0, False, 0)
    _pI(_st, 40512, (((((((_cast_dyn(_v_v80, 4, 0xffffffff, False, 0x80000000, 0x100000000)) - (((((((2) * (_cast_dyn(_v_v80, 4, 0xffffffff, False, 0x80000000, 0x100000000))) & 0xffffffff)) & (1788886482)) & 0xffffffff))) & 0xffffffff)) + (894443241)) & 0xffffffff)) & 0xffffffff)
    _v_v83 = _cs32(_ixor(_iadd((((((_v_v74) - (((((((2) * (((_v_v74) & 0xff))) & 0xffffffff)) & (114)) & 0xffffffff))) & 0xffffffff)) << ((16) & 63)), 272171008), 272171008))
    _v_v45 = _lo_assign(_v_v45, _ixor(_iadd((((((_cast_dyn(_v_v45, 4, 0xffffffff, False, 0x80000000, 0x100000000)) - (((((((2) * (_cast_dyn(_v_v45, 2, 0xffff, False, 0x8000, 0x10000))) & 0xffffffff)) & (418)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 351457536), 351457536), 0, False, 0)
    _v_v80 = _lo_assign(_v_v80, ((((((((((((_v_v83) - (((((((2) * (_v_v83)) & 0xffffffff)) & (2007105536)) & 0xffffffff))) & 0xffffffff)) + (1003601407)) & 0xffffffff)) ^ (1003601407)) & 0xffffffff)) | ((((((((((_cast_dyn(_v_v45, 4, 0xffffffff, False, 0x80000000, 0x100000000)) - (((((((2) * (_cast_dyn(_v_v45, 4, 0xffffffff, False, 0x80000000, 0x100000000))) & 0xffffffff)) & (1349455360)) & 0xffffffff))) & 0xffffffff)) + (674727761)) & 0xffffffff)) ^ (674727761)) & 0xffffffff))) & 0xffffffff), 0, False, 0)
    _v_v84 = _cs32(_ixor(_iadd((((((_v_v73) - (((((((2) * (((_v_v73) & 0xffff))) & 0xffffffff)) & (284)) & 0xffffffff))) & 0xffffffff)) << ((16) & 63)), 1569587200), 1569587200))
    _v_v66 = (_ixor(_iadd((((((((_v_v66) & 0xffffffff)) - (((((((2) * (((_v_v66) & 0xffff))) & 0xffffffff)) & (492)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 1511126528), 1511126528)) & 0xffffffff
    _v_v66 = (_ior((((((((((_v_v84) - (((((((2) * (_v_v84)) & 0xffffffff)) & (2705457152)) & 0xffffffff))) & 0xffffffff)) + (1352748374)) & 0xffffffff)) ^ (1352748374)) & 0xffffffff), _ixor(_iadd(_isub(_v_v66, _iand(_imul(2, _v_v66), 3992184832)), 1996092499), 1996092499))) & 0xffffffff
    _v_v85 = _cs32(_iadd(_isub(_v_v66, _iand(_imul(2, _v_v66), 3545072316)), 1772536158))
    _v_v45 = _lo_assign(_v_v45, _ior(_bxor(_badd(_bsub(_v_v78, _iand(_bmul(2, _v_v78), 1473371964)), 736685982), 736685982), _ixor(_iadd(_isub(_bxor(_uQ(_st, 40576)[0], 77), _iand(_imul(2, _bxor(_uQ(_st, 40576)[0], 77)), 4294967268)), 1953140722), 1953140722)), 0, False, 0)
    _v_v66 = ((((_ld_rel(_v_v81, 1 * int((((((((((((_uI(_st, 40568)[0]) >> 16) & 0xff)) & 0xff)) ^ (224)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _v_v66 = (_ixor(_isub((((((((_v_v66) & 0xffffffff)) - (((((((2) * (((_v_v66) & 0xff))) & 0xffffffff)) & (118)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 1445774592), 2849192704)) & 0xffffffff
    _v_v66 = (_ior(_ixor(_iadd(_iadd(_imul((-(2)), _ixor(_iand(_ixor(_isub(((_cast_dyn(_uQ(_st, 40336)[0], 4, 0xffffffff, False, 0x80000000, 0x100000000)) << ((16) & 63)), 1944977408), 2349989888), 2147352576), _iand(_isub(((_cast_dyn(_uQ(_st, 40336)[0], 4, 0xffffffff, False, 0x80000000, 0x100000000)) << ((16) & 63)), 1944977408), 4718592))), _ixor(_isub(((_cast_dyn(_uQ(_st, 40336)[0], 4, 0xffffffff, False, 0x80000000, 0x100000000)) << ((16) & 63)), 1944977408), 2349989888)), 2142693549), 2142693549), _ixor(_iadd(_isub(_v_v66, _iand(_imul(2, _v_v66), 2156075520)), 1078037819), 1078037819))) & 0xffffffff
    _pI(_st, 40544, (_iadd(_isub(_v_v66, _iand(_imul(2, _v_v66), 686148760)), 343074380)) & 0xffffffff)
    _v_v65 = ((((_ld_rel(_v_v81, 1 * int(_iadd(_bxor(_uQ(_st, 40536)[0], 170), 14400)), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _v_v65 = (_ior((((_uI(_st, 40424)[0]) ^ (2119299525)) & 0xffffffff), _ixor(_iadd(_isub(_v_v65, ((((((2) * (((_v_v65) & 0xff))) & 0xffffffff)) & (20)) & 0xffffffff)), 928742666), 928742666))) & 0xffffffff
    _pI(_st, 39616, (_iadd(_isub(_v_v65, _iand(_imul(2, _v_v65), 4251701274)), 2125850637)) & 0xffffffff)
    _v_v66 = ((((_ld_rel(_v_v81, 1 * int((((((((((((_uI(_st, 40168)[0]) >> 16) & 0xff)) & 0xff)) ^ (61)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _v_v86 = _cs32((((_ld_rel(_v_v81, 1 * int((((((((((_uQ(_st, 40048)[0]) >> 24) & 0xff)) ^ (16)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff))
    _v_v69 = _lo_assign(_v_v69, _ixor(_iadd((((((_cast_dyn(_v_v69, 4, 0xffffffff, False, 0x80000000, 0x100000000)) - (((((((2) * (_cast_dyn(_v_v69, 2, 0xffff, False, 0x8000, 0x10000))) & 0xffffffff)) & (358)) & 0xffffffff))) & 0xffffffff)) << ((16) & 63)), 1085472768), 1085472768), 0, True, 0)
    _v_v62 = (_ior(_bxor(_badd(_bsub(_v_v69, _imul(2, _band(_v_v69, 1785659392))), 1081071320), 1081071320), _ixor(_iadd(_isub(_ixor(_iadd(((((_v_v62) & 0xffffffff)) << ((8) & 63)), 159204608), 159204608), _iand(_imul(2, _ixor(_iadd(((((_v_v62) & 0xffffffff)) << ((8) & 63)), 159204608), 159204608)), 616307200)), 308153811), 308153811))) & 0xffffffff
    _pI(_st, 40536, (_iadd(_isub(_v_v62, _iand(_imul(2, _v_v62), 1258246720)), 629123360)) & 0xffffffff)
    _v_v62 = (_ior((((_v_v85) ^ (1772536158)) & 0xffffffff), _ixor(_iadd(_isub(_bxor(_uQ(_st, 40000)[0], 77), ((((((2) * ((((_cast_dyn(_uQ(_st, 40000)[0], 1, 0xff, False, 0x80, 0x100)) ^ (77)) & 0xffffffff))) & 0xffffffff)) & (94)) & 0xffffffff)), 316956719), 316956719))) & 0xffffffff
    _v_v87 = _cs32(_ixor(_iadd((((((_v_v76) - (((((((2) * (_v_v76)) & 0xffffffff)) & (8586866)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 1099118848), 1099118848))
    _v_v66 = (_ixor(_iadd((((((((_v_v66) & 0xffffffff)) - (((((((2) * (((_v_v66) & 0xff))) & 0xffffffff)) & (68)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 1543643648), 1543643648)) & 0xffffffff
    _v_v66 = (_ior(_ixor(_iadd(_isub(_ixor(_iadd(((((_v_v60) & 0xffffffff)) << ((16) & 63)), 693895168), 693895168), _iand(_imul(2, _ixor(_iadd(((((_v_v60) & 0xffffffff)) << ((16) & 63)), 693895168), 693895168)), 2674524160)), 1337293689), 1337293689), _ixor(_iadd(_isub(_v_v66, _iand(_imul(2, _v_v66), 1654345728)), 827173012), 827173012))) & 0xffffffff
    _pI(_st, 40568, (_iadd(_isub(_v_v66, _iand(_imul(2, _v_v66), 2962221528)), 1481110764)) & 0xffffffff)
    _v_v66 = (_ixor(_isub(((_cast_dyn(_uQ(_st, 40016)[0], 4, 0xffffffff, False, 0x80000000, 0x100000000)) << ((16) & 63)), 1534787584), 2760179712)) & 0xffffffff
    _v_v78 = _lo_assign(_v_v78, _ixor(_isub(((_cast_dyn(_uQ(_st, 40304)[0], 4, 0xffffffff, False, 0x80000000, 0x100000000)) << ((8) & 63)), 1501052928), 2793914368), 0, True, 0)
    _v_v66 = (_ior(_ixor(_iadd(_isub(_v_v66, _iand(_imul(2, _v_v66), 3839361024)), 1919691716), 1919691716), _bxor(_badd(_bsub(_v_v78, _iand(_bmul(2, _v_v78), 1280344064)), 640172100), 640172100))) & 0xffffffff
    _v_v88 = _cs32(_iadd(_isub(_v_v66, _iand(_imul(2, _v_v66), 1407283698)), 703641849))
    _v_v62 = (_ixor(_iadd((((((((_v_v62) & 0xffffffff)) - (((((((2) * (((_v_v62) & 0xffffffff))) & 0xffffffff)) & (340880)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 43632640), 43632640)) & 0xffffffff
    _v_v60 = (_iadd(_isub(_v_v62, _iand(_imul(2, _v_v62), 3947123712)), 1973561940)) & 0xffffffff
    _v_v66 = ((((_ld_rel(_v_v81, 1 * int(_iadd(_bxor(_uQ(_st, 40744)[0], 244), 14400)), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _v_v66 = (_ior((((((((((_v_v87) - (((((((2) * (_v_v87)) & 0xffffffff)) & (870200320)) & 0xffffffff))) & 0xffffffff)) + (435100387)) & 0xffffffff)) ^ (435100387)) & 0xffffffff), _ixor(_iadd(_isub(_v_v66, ((((((2) * (((_v_v66) & 0xff))) & 0xffffffff)) & (116)) & 0xffffffff)), 1347263802), 1347263802))) & 0xffffffff
    _pI(_st, 40744, (_iadd(_isub(_v_v66, _iand(_imul(2, _v_v66), 3424304014)), 1712152007)) & 0xffffffff)
    _st_st8i(7960, 40704, ((((((_ld_rel(_v_v81, 1 * int((((((((((_uQ(_st, 39624)[0]) >> 24) & 0xff)) ^ (115)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff)) - ((((2) * (((((((_ld_rel(_v_v81, 1 * int((((((((((_uQ(_st, 39624)[0]) >> 24) & 0xff)) ^ (115)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff)) & (64)) & 0xffffffff))) & 0xffffffff))) & 0xffffffff))
    _v_v89 = _coerce_dyn(_v_v81, 0xff, False, 0x0, 0x0)
    _v_v65 = ((((_ld_rel(_v_v81, 1 * int((((((((((((_uI(_st, 40208)[0]) >> 16) & 0xff)) & 0xff)) ^ (86)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _v_v66 = (_ior((((_uI(_st, 40528)[0]) ^ (45880473)) & 0xffffffff), _ixor(_iadd(_isub(_bxor(_uQ(_st, 40592)[0], 77), ((((((2) * ((((_cast_dyn(_uQ(_st, 40592)[0], 2, 0xffff, False, 0x8000, 0x10000)) ^ (77)) & 0xffffffff))) & 0xffffffff)) & (306)) & 0xffffffff)), 1878609305), 1878609305))) & 0xffffffff
    _pQ(_st, 40592, (((((((_ld_rel(_v_v81, 1 * int((((((((((_ld_st8(7224, 39968)) >> 24) & 0xff)) ^ (81)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff)) - ((((2) * (((((((_ld_rel(_v_v81, 1 * int((((((((((_ld_st8(7224, 39968)) >> 24) & 0xff)) ^ (81)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff)) & (85)) & 0xffffffff))) & 0xffffffff))) & 0xffffffff)) & 0xffffffffffffffff)
    _v_v78 = _lo_assign(_v_v78, _ior((((((((((_cast_dyn(_v_v80, 4, 0xffffffff, False, 0x80000000, 0x100000000)) - (((((((2) * (_cast_dyn(_v_v80, 4, 0xffffffff, False, 0x80000000, 0x100000000))) & 0xffffffff)) & (846956582)) & 0xffffffff))) & 0xffffffff)) + (423478291)) & 0xffffffff)) ^ (423478291)) & 0xffffffff), _ixor(_iadd(_isub(_bxor(_uQ(_st, 40600)[0], 77), ((((((2) * ((((_cast_dyn(_uQ(_st, 40600)[0], 1, 0xff, False, 0x80, 0x100)) ^ (77)) & 0xffffffff))) & 0xffffffff)) & (84)) & 0xffffffff)), 1064775722), 1064775722)), 0, True, 0)
    _v_v90 = _cs32((((_ld_rel(_v_v81, 1 * int((((((((((((_uI(_st, 40616)[0]) >> 16) & 0xff)) & 0xff)) ^ (214)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff))
    _v_v80 = _lo_assign(_v_v80, (((_ld_rel(_v_v81, 1 * int((((((((((((_uI(_st, 40784)[0]) >> 16) & 0xff)) & 0xff)) ^ (84)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff), 0, False, 0)
    _st_st8i(7224, 39968, (((_cast_dyn(_v_v80, 4, 0xffffffff, False, 0x80000000, 0x100000000)) - (((((((2) * (_cast_dyn(_v_v80, 2, 0xffff, False, 0x8000, 0x10000))) & 0xffffffff)) & (258)) & 0xffffffff))) & 0xffffffff))
    _v_v62 = ((((_ld_rel(_v_v81, 1 * int(_iadd(_bxor(_uQ(_st, 40560)[0], 126), 14400)), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _v_v62 = (_ior(_ixor(_v_v60, 1973561940), _ixor(_iadd(_isub(_v_v62, ((((((2) * (((_v_v62) & 0xffff))) & 0xffffffff)) & (284)) & 0xffffffff)), 1634453390), 1634453390))) & 0xffffffff
    _pI(_st, 39624, (_iadd(_isub(_v_v62, _iand(_imul(2, _v_v62), 3436025140)), 1718012570)) & 0xffffffff)
    _v_v60 = ((((_ld_rel(_v_v81, 1 * int(_iadd(_bxor(_uQ(_st, 40752)[0], 154), 14400)), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _v_v60 = (_ior((((_uI(_st, 40352)[0]) ^ (2098441178)) & 0xffffffff), _ixor(_iadd(_isub(_v_v60, ((((((2) * (((_v_v60) & 0xffff))) & 0xffffffff)) & (380)) & 0xffffffff)), 1365609918), 1365609918))) & 0xffffffff
    _pI(_st, 39600, (_iadd(_isub(_v_v60, _iand(_imul(2, _v_v60), 3952573712)), 1976286856)) & 0xffffffff)
    _v_v91 = _cs32((((_ld_rel(_v_v81, 1 * int((((((((((((_uI(_st, 40344)[0]) >> 16) & 0xff)) & 0xff)) ^ (219)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff))
    _v_v60 = (_ior((((_uI(_st, 40512)[0]) ^ (894443241)) & 0xffffffff), _ixor(_iadd(_isub(_bxor(_uQ(_st, 40584)[0], 77), ((((((2) * ((((_cast_dyn(_uQ(_st, 40584)[0], 2, 0xffff, False, 0x8000, 0x10000)) ^ (77)) & 0xffffffff))) & 0xffffffff)) & (262)) & 0xffffffff)), 968509059), 968509059))) & 0xffffffff
    _v_v78 = _lo_assign(_v_v78, _ixor(_iadd((((((_cast_dyn(_v_v78, 4, 0xffffffff, False, 0x80000000, 0x100000000)) - (((((((2) * (_cast_dyn(_v_v78, 4, 0xffffffff, False, 0x80000000, 0x100000000))) & 0xffffffff)) & (16654464)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 2131771392), 2131771392), 0, True, 0)
    _v_v92 = _coerce_dyn(_badd(_bsub(_v_v78, _iand(_bmul(2, _v_v78), 4287607808)), 2143803974), 0xffffffff, True, 0x80000000, 0x100000000)
    _v_v80 = _lo_assign(_v_v80, _ior((((_v_v88) ^ (703641849)) & 0xffffffff), _ixor(_iadd(_isub(_bxor(_uQ(_st, 40680)[0], 77), ((((((2) * ((((_cast_dyn(_uQ(_st, 40680)[0], 2, 0xffff, False, 0x8000, 0x10000)) ^ (77)) & 0xffffffff))) & 0xffffffff)) & (330)) & 0xffffffff)), 1403410597), 1403410597)), 0, False, 0)
    _v_v81 = _lo_assign(_v_v81, (((_ld_rel(_v_v81, 1 * int((((((((((_uQ(_st, 40608)[0]) >> 24) & 0xff)) ^ (28)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff), 0, False, 0)
    _v_v80 = _lo_assign(_v_v80, _ixor(_iadd((((((_cast_dyn(_v_v80, 4, 0xffffffff, False, 0x80000000, 0x100000000)) - (((((((2) * (_cast_dyn(_v_v80, 4, 0xffffffff, False, 0x80000000, 0x100000000))) & 0xffffffff)) & (1975668)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 252885504), 252885504), 0, False, 0)
    _v_v62 = (_ixor(_iadd(((_cast_dyn(_uQ(_st, 40368)[0], 4, 0xffffffff, False, 0x80000000, 0x100000000)) << ((16) & 63)), 31260672), 31260672)) & 0xffffffff
    _v_v65 = (_ixor(_iadd((((((((_v_v65) & 0xffffffff)) - (((((((2) * (((_v_v65) & 0xffff))) & 0xffffffff)) & (396)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 1088210432), 1088210432)) & 0xffffffff
    _v_v65 = (_ior(_ixor(_iadd(_isub(_v_v62, _iand(_imul(2, _v_v62), 856817664)), 428448053), 428448053), _ixor(_iadd(_isub(_v_v65, _iand(_imul(2, _v_v65), 160380416)), 80190208), 80190208))) & 0xffffffff
    _v_v93 = _cs32(_ior(_ixor(_iadd(_isub(_v_v65, _iand(_imul(2, _v_v65), 1362937292)), 681468646), 681468646), _ixor(_iadd(_isub(_bxor(_uQ(_st, 39632)[0], 77), _iand(_imul(2, _bxor(_uQ(_st, 39632)[0], 77)), 4294967238)), 486268387), 486268387)))
    _v_v65 = ((((_ld_rel(_v_v89, 1 * int(_iadd(_bxor(_uQ(_st, 40712)[0], 184), 14400)), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _v_v65 = (_ior((((((((((_cast_dyn(_v_v80, 4, 0xffffffff, False, 0x80000000, 0x100000000)) - (((((((2) * (_cast_dyn(_v_v80, 4, 0xffffffff, False, 0x80000000, 0x100000000))) & 0xffffffff)) & (1932741632)) & 0xffffffff))) & 0xffffffff)) + (966370898)) & 0xffffffff)) ^ (966370898)) & 0xffffffff), _ixor(_iadd(_isub(_v_v65, ((((((2) * (((_v_v65) & 0xffff))) & 0xffffffff)) & (388)) & 0xffffffff)), 559238082), 559238082))) & 0xffffffff
    _pI(_st, 39632, (_iadd(_isub(_v_v65, _iand(_imul(2, _v_v65), 2141455960)), 1070727980)) & 0xffffffff)
    _v_v65 = ((((_ld_rel(_v_v89, 1 * int((((((((((((_uI(_st, 40736)[0]) >> 16) & 0xff)) & 0xff)) ^ (193)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _v_v81 = _lo_assign(_v_v81, _ixor(_iadd((((((_cast_dyn(_v_v81, 4, 0xffffffff, False, 0x80000000, 0x100000000)) - ((((2) * ((((_cast_dyn(_v_v81, 1, 0xff, False, 0x80, 0x100)) & (116)) & 0xffffffff))) & 0xffffffff))) & 0xffffffff)) << ((16) & 63)), 2104754176), 2104754176), 0, False, 0)
    _v_v65 = (_ixor(_isub((((((((_v_v65) & 0xffffffff)) - (((((((2) * (((_v_v65) & 0xff))) & 0xffffffff)) & (102)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 1662242048), 2632725248)) & 0xffffffff
    _v_v65 = (_ior((((((((((_cast_dyn(_v_v81, 4, 0xffffffff, False, 0x80000000, 0x100000000)) - (((((((2) * (_cast_dyn(_v_v81, 4, 0xffffffff, False, 0x80000000, 0x100000000))) & 0xffffffff)) & (4175822848)) & 0xffffffff))) & 0xffffffff)) + (2087945615)) & 0xffffffff)) ^ (2087945615)) & 0xffffffff), _ixor(_iadd(_isub(_v_v65, _iand(_imul(2, _v_v65), 2723578880)), 1361789522), 1361789522))) & 0xffffffff
    _v_v81 = _lo_assign(_v_v81, _iadd(_isub(_v_v65, _iand(_imul(2, _v_v65), 3501859426)), 1750929713), 0, False, 0)
    _v_v65 = (_ior((((_uI(_st, 40544)[0]) ^ (343074380)) & 0xffffffff), _ixor(_iadd(_isub(_bxor(_uQ(_st, 40720)[0], 77), ((((((2) * ((((_cast_dyn(_uQ(_st, 40720)[0], 1, 0xff, False, 0x80, 0x100)) ^ (77)) & 0xffffffff))) & 0xffffffff)) & (94)) & 0xffffffff)), 1302452015), 1302452015))) & 0xffffffff
    _v_v45 = _lo_assign(_v_v45, _ixor(_isub((((((_cast_dyn(_v_v45, 4, 0xffffffff, False, 0x80000000, 0x100000000)) - (((((((2) * (_cast_dyn(_v_v45, 4, 0xffffffff, False, 0x80000000, 0x100000000))) & 0xffffffff)) & (482496)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 2085724160), 2209243136), 0, False, 0)
    _v_v94 = _cs32(_ixor(_iadd((((((_v_v93) - (((((((2) * (_v_v93)) & 0xffffffff)) & (15532660)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 1988180480), 1988180480))
    _v_v66 = (_ixor(_iadd((((((((_v_v66) & 0xffffffff)) - (((((((2) * (((_v_v66) & 0xffffffff))) & 0xffffffff)) & (14072132)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 1801232896), 1801232896)) & 0xffffffff
    _v_v78 = _lo_assign(_v_v78, (((_ld_rel(_v_v89, 1 * int(_iadd(_bxor(_uQ(_st, 40760)[0], 73), 14400)), 1)) ^ (77)) & 0xffffffff), 0, True, 0)
    _v_v80 = _lo_assign(_v_v80, _ior(_bxor(_v_v92, 2143803974), _bxor(_badd(_bsub(_v_v78, ((((((2) * (_cast_dyn(_v_v78, 2, 0xffff, False, 0x8000, 0x10000))) & 0xffffffff)) & (380)) & 0xffffffff)), 2113621694), 2113621694)), 0, False, 0)
    _pI(_st, 40760, (((((((_cast_dyn(_v_v80, 4, 0xffffffff, False, 0x80000000, 0x100000000)) - (((((((2) * (_cast_dyn(_v_v80, 4, 0xffffffff, False, 0x80000000, 0x100000000))) & 0xffffffff)) & (1130209380)) & 0xffffffff))) & 0xffffffff)) + (565104690)) & 0xffffffff)) & 0xffffffff)
    _v_v80 = _lo_assign(_v_v80, _ior(_ixor(_iadd(_isub(_v_v66, _iand(_imul(2, _v_v66), 1698055680)), 849028051), 849028051), _ixor(_iadd(_iadd(_imul((-(2)), ((((((_ld_rel(_v_v89, 1 * int(_iadd(_bxor(_uQ(_st, 40728)[0], 219), 14400)), 1)) ^ (77)) & 0xffffffff)) & (117)) & 0xffffffff)), (((_ld_rel(_v_v89, 1 * int(_iadd(_bxor(_uQ(_st, 40728)[0], 219), 14400)), 1)) ^ (77)) & 0xffffffff)), 1787533685), 1787533685)), 0, False, 0)
    _pI(_st, 39536, (((((((_cast_dyn(_v_v80, 4, 0xffffffff, False, 0x80000000, 0x100000000)) - (((((((2) * (_cast_dyn(_v_v80, 4, 0xffffffff, False, 0x80000000, 0x100000000))) & 0xffffffff)) & (2814892222)) & 0xffffffff))) & 0xffffffff)) + (1407446111)) & 0xffffffff)) & 0xffffffff)
    _v_v78 = _lo_assign(_v_v78, (((_ld_rel(_v_v89, 1 * int((((((((((_uQ(_st, 40448)[0]) >> 24) & 0xff)) ^ (18)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff), 0, True, 0)
    _v_v60 = (_ixor(_isub((((((((_v_v60) & 0xffffffff)) - (((((((2) * (((_v_v60) & 0xffffffff))) & 0xffffffff)) & (10367128)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 820491264), 3474476032)) & 0xffffffff
    _pI(_st, 40720, (_iadd(_isub(_v_v60, _iand(_imul(2, _v_v60), 1266408448)), 633204336)) & 0xffffffff)
    _v_v60 = ((((_ld_rel(_v_v89, 1 * int(_iadd(_bxor(_uQ(_st, 40288)[0], 127), 14400)), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _v_v60 = (_ior((((((((((_v_v94) - (((((((2) * (_v_v94)) & 0xffffffff)) & (1061012992)) & 0xffffffff))) & 0xffffffff)) + (530506740)) & 0xffffffff)) ^ (530506740)) & 0xffffffff), _ixor(_iadd(_isub(_v_v60, ((((((2) * (((_v_v60) & 0xffff))) & 0xffffffff)) & (478)) & 0xffffffff)), 1788621807), 1788621807))) & 0xffffffff
    _pI(_st, 39504, (_iadd(_isub(_v_v60, _iand(_imul(2, _v_v60), 2287905274)), 1143952637)) & 0xffffffff)
    _v_v95 = _cs32(_ior((((_uI(_st, 40536)[0]) ^ (629123360)) & 0xffffffff), _ixor(_iadd(_isub(_bxor(_uQ(_st, 40384)[0], 77), ((((((2) * ((((_cast_dyn(_uQ(_st, 40384)[0], 2, 0xffff, False, 0x8000, 0x10000)) ^ (77)) & 0xffffffff))) & 0xffffffff)) & (272)) & 0xffffffff)), 700177800), 700177800)))
    _v_v60 = (_ior((((_cast_dyn(_v_v81, 4, 0xffffffff, False, 0x80000000, 0x100000000)) ^ (1750929713)) & 0xffffffff), _ixor(_iadd(_isub(_bxor(_uQ(_st, 40224)[0], 77), (((2) * (((((((_cast_dyn(_uQ(_st, 40224)[0], 1, 0xff, False, 0x80, 0x100)) ^ (77)) & 0xffffffff)) & (89)) & 0xffffffff))) & 0xffffffff)), 1873173337), 1873173337))) & 0xffffffff
    _v_v60 = (_ixor(_isub((((((((_v_v60) & 0xffffffff)) - (((((((2) * (((_v_v60) & 0xffffffff))) & 0xffffffff)) & (16022616)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 96588800), 4198378496)) & 0xffffffff
    _pI(_st, 40784, (_iadd(_isub(_v_v60, _iand(_imul(2, _v_v60), 3468805120)), 1734402636)) & 0xffffffff)
    _v_v65 = (_ixor(_isub((((((((_v_v65) & 0xffffffff)) - (((((((2) * (((_v_v65) & 0xffffffff))) & 0xffffffff)) & (347198)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 2103042304), 2191924992)) & 0xffffffff
    _v_v60 = (_iadd(_isub(_v_v65, _iand(_imul(2, _v_v65), 1037737984)), 518869220)) & 0xffffffff
    _v_v65 = (_ior((((_uI(_st, 40568)[0]) ^ (1481110764)) & 0xffffffff), _ixor(_iadd(_isub(_bxor(_uQ(_st, 40264)[0], 77), (((2) * (((((((_cast_dyn(_uQ(_st, 40264)[0], 1, 0xff, False, 0x80, 0x100)) ^ (77)) & 0xffffffff)) & (103)) & 0xffffffff))) & 0xffffffff)), 545049959), 545049959))) & 0xffffffff
    _v_v66 = ((((_ld_rel(_v_v89, 1 * int(_iadd(_bxor(_uQ(_st, 40768)[0], 79), 14400)), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _v_v66 = (_ior(_ixor(_v_v60, 518869220), _ixor(_iadd(_isub(_v_v66, ((((((2) * (((_v_v66) & 0xffff))) & 0xffffffff)) & (318)) & 0xffffffff)), 91499423), 91499423))) & 0xffffffff
    _pI(_st, 39512, (_iadd(_isub(_v_v66, _iand(_imul(2, _v_v66), 3380807956)), 1690403978)) & 0xffffffff)
    _v_v66 = ((((_ld_rel(_v_v89, 1 * int((((((((((_uQ(_st, 39384)[0]) >> 24) & 0xff)) ^ (106)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _v_v62 = (_ixor(_isub(((_cast_dyn(_uQ(_st, 40400)[0], 4, 0xffffffff, False, 0x80000000, 0x100000000)) << ((16) & 63)), 1310720), 4293656576)) & 0xffffffff
    _v_v96 = ((_ixor(_isub((((((_v_v91) - (((((((2) * (((_v_v91) & 0xff))) & 0xffffffff)) & (20)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 2072573440), 2222393856)) & 0xffffffff)
    _v_v62 = (_ior(_ixor(_iadd(_isub(_v_v62, _iand(_imul(2, _v_v62), 1871708160)), 935914184), 935914184), (((((((((_v_v96) - (((((((2) * (_v_v96)) & 0xffffffff)) & (4091862016)) & 0xffffffff))) & 0xffffffff)) + (2045931039)) & 0xffffffff)) ^ (2045931039)) & 0xffffffff))) & 0xffffffff
    _pI(_st, 40752, (_iadd(_isub(_v_v62, _iand(_imul(2, _v_v62), 1037501790)), 518750895)) & 0xffffffff)
    _v_v60 = ((((_ld_rel(_v_v89, 1 * int((((((((((((_uI(_st, 40520)[0]) >> 16) & 0xff)) & 0xff)) ^ (77)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _v_v62 = (_ior((((((((((_cast_dyn(_v_v45, 4, 0xffffffff, False, 0x80000000, 0x100000000)) - (((((((2) * (_cast_dyn(_v_v45, 4, 0xffffffff, False, 0x80000000, 0x100000000))) & 0xffffffff)) & (1854745600)) & 0xffffffff))) & 0xffffffff)) + (927372978)) & 0xffffffff)) ^ (927372978)) & 0xffffffff), _ixor(_iadd(_iadd(_imul((-(2)), ((((((_ld_rel(_v_v89, 1 * int(_iadd(_bxor(_uQ(_st, 40808)[0], 139), 14400)), 1)) ^ (77)) & 0xffffffff)) & (74)) & 0xffffffff)), (((_ld_rel(_v_v89, 1 * int(_iadd(_bxor(_uQ(_st, 40808)[0], 139), 14400)), 1)) ^ (77)) & 0xffffffff)), 1509752138), 1509752138))) & 0xffffffff
    _pI(_st, 39384, (_iadd(_isub(_v_v62, _iand(_imul(2, _v_v62), 1825023112)), 912511556)) & 0xffffffff)
    _v_v97 = ((_ixor(_isub((((((_v_v86) - (((((((2) * (((_v_v86) & 0xffff))) & 0xffffffff)) & (484)) & 0xffffffff))) & 0xffffffff)) << ((16) & 63)), 1728970752), 2565996544)) & 0xffffffff)
    _v_v98 = _cs32(_ixor(_iadd((((((_v_v90) - (((((((2) * (((_v_v90) & 0xffff))) & 0xffffffff)) & (492)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 1692202496), 1692202496))
    _v_v80 = _lo_assign(_v_v80, ((((((((((((_v_v97) - (((((((2) * (_v_v97)) & 0xffffffff)) & (6946816)) & 0xffffffff))) & 0xffffffff)) + (3527168)) & 0xffffffff)) ^ (3527168)) & 0xffffffff)) | ((((((((((_v_v98) - (((((((2) * (_v_v98)) & 0xffffffff)) & (1562696704)) & 0xffffffff))) & 0xffffffff)) + (781348433)) & 0xffffffff)) ^ (781348433)) & 0xffffffff))) & 0xffffffff), 0, False, 0)
    _v_v99 = _cs32((((_ld_rel(_v_v89, 1 * int((((((((((((_uI(_st, 39048)[0]) >> 16) & 0xff)) & 0xff)) ^ (54)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff))
    _v_v100 = _cs32(((((((_ld_rel(_v_v89, 1 * int((((((((((_uQ(_st, 39104)[0]) >> 24) & 0xff)) ^ (127)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff)) - ((((2) * (((((((_ld_rel(_v_v89, 1 * int((((((((((_uQ(_st, 39104)[0]) >> 24) & 0xff)) ^ (127)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff)) & (122)) & 0xffffffff))) & 0xffffffff))) & 0xffffffff))
    _v_v62 = ((((_ld_rel(_v_v89, 1 * int((((((((((_uQ(_st, 40376)[0]) >> 24) & 0xff)) ^ (29)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _pQ(_st, 40768, ((((((_v_v62) & 0xffffffff)) - (((((((2) * (((_v_v62) & 0xffff))) & 0xffffffff)) & (382)) & 0xffffffff))) & 0xffffffff)) & 0xffffffffffffffff)
    _v_v80 = _lo_assign(_v_v80, _ior((((((((((_cast_dyn(_v_v80, 4, 0xffffffff, False, 0x80000000, 0x100000000)) - (((((((2) * (_cast_dyn(_v_v80, 4, 0xffffffff, False, 0x80000000, 0x100000000))) & 0xffffffff)) & (3511346452)) & 0xffffffff))) & 0xffffffff)) + (1755673226)) & 0xffffffff)) ^ (1755673226)) & 0xffffffff), _ixor(_iadd(_isub(_bxor(_uQ(_st, 39872)[0], 77), ((((((2) * ((((_cast_dyn(_uQ(_st, 39872)[0], 2, 0xffff, False, 0x8000, 0x10000)) ^ (77)) & 0xffffffff))) & 0xffffffff)) & (272)) & 0xffffffff)), 1152933000), 1152933000)), 0, False, 0)
    _v_v78 = _lo_assign(_v_v78, _ixor(_isub((((((_cast_dyn(_v_v78, 4, 0xffffffff, False, 0x80000000, 0x100000000)) - (((((((2) * (_cast_dyn(_v_v78, 2, 0xffff, False, 0x8000, 0x10000))) & 0xffffffff)) & (310)) & 0xffffffff))) & 0xffffffff)) << ((16) & 63)), 1734672384), 2560294912), 0, True, 0)
    _v_v60 = (_ixor(_isub((((((((_v_v60) & 0xffffffff)) - (((((((2) * (((_v_v60) & 0xffff))) & 0xffffffff)) & (376)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 1698644992), 2596322304)) & 0xffffffff
    _v_v60 = (_ior(_bxor(_badd(_bsub(_v_v78, _iand(_bmul(2, _v_v78), 14417920)), 7273860), 7273860), _ixor(_iadd(_isub(_v_v60, _iand(_imul(2, _v_v60), 1379893248)), 689946662), 689946662))) & 0xffffffff
    _v_v62 = (_ior(_ixor(_iadd(_isub(_v_v60, _iand(_imul(2, _v_v60), 1452221192)), 726110596), 726110596), _ixor(_iadd(_isub(_bxor(_uQ(_st, 39040)[0], 77), ((((((2) * ((((_cast_dyn(_uQ(_st, 39040)[0], 2, 0xffff, False, 0x8000, 0x10000)) ^ (77)) & 0xffffffff))) & 0xffffffff)) & (304)) & 0xffffffff)), 385086360), 385086360))) & 0xffffffff
    _pQ(_st, 40728, ((((((_v_v62) & 0xffffffff)) - (((((((2) * (((_v_v62) & 0xffffffff))) & 0xffffffff)) & (7075520)) & 0xffffffff))) & 0xffffffff)) & 0xffffffffffffffff)
    _v_v78 = _lo_assign(_v_v78, (((_ld_rel(_v_v89, 1 * int((((((((((_uQ(_st, 39920)[0]) >> 24) & 0xff)) ^ (42)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff), 0, True, 0)
    _v_v80 = _lo_assign(_v_v80, _ixor(_isub((((((_cast_dyn(_v_v80, 4, 0xffffffff, False, 0x80000000, 0x100000000)) - (((((((2) * (_cast_dyn(_v_v80, 4, 0xffffffff, False, 0x80000000, 0x100000000))) & 0xffffffff)) & (4512980)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 1569822208), 2725145088), 0, False, 0)
    _pI(_st, 40808, (((((((_cast_dyn(_v_v80, 4, 0xffffffff, False, 0x80000000, 0x100000000)) - (((((((2) * (_cast_dyn(_v_v80, 4, 0xffffffff, False, 0x80000000, 0x100000000))) & 0xffffffff)) & (2567582208)) & 0xffffffff))) & 0xffffffff)) + (1283791269)) & 0xffffffff)) & 0xffffffff)
    _v_v65 = (_ixor(_isub((((((((_v_v65) & 0xffffffff)) - (((((((2) * (((_v_v65) & 0xffffffff))) & 0xffffffff)) & (7533616)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 1183180800), 3111786496)) & 0xffffffff
    _pI(_st, 40712, (_iadd(_isub(_v_v65, _iand(_imul(2, _v_v65), 3890404352)), 1945202324)) & 0xffffffff)
    _v_v81 = _lo_assign(_v_v81, (((_ld_rel(_v_v89, 1 * int((((((((((_uQ(_st, 39056)[0]) >> 24) & 0xff)) ^ (13)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff), 0, False, 0)
    _v_v60 = (_ixor(_iadd(((_cast_dyn(_uQ(_st, 40592)[0], 4, 0xffffffff, False, 0x80000000, 0x100000000)) << ((16) & 63)), 2052390912), 2052390912)) & 0xffffffff
    _v_v65 = (_iadd(_isub(_v_v60, _iand(_imul(2, _v_v60), 478019584)), 239054378)) & 0xffffffff
    _v_v60 = (_ixor(_iadd(((_cast_dyn(_ld_st8(7224, 39968), 4, 0xffffffff, False, 0x80000000, 0x100000000)) << ((8) & 63)), 380272896), 380272896)) & 0xffffffff
    _v_v62 = (_ior(_ixor(_v_v65, 239054378), _ixor(_iadd(_isub(_v_v60, _iand(_imul(2, _v_v60), 3826527232)), 1913263652), 1913263652))) & 0xffffffff
    _v_v101 = _cs32(_iadd(_isub(_v_v62, _iand(_imul(2, _v_v62), 4076514676)), 2038257338))
    _v_v80 = _lo_assign(_v_v80, (((_ld_rel(_v_v89, 1 * int((((((((((((_uI(_st, 39160)[0]) >> 16) & 0xff)) & 0xff)) ^ (141)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff), 0, False, 0)
    _v_v102 = _coerce_dyn(_v_v89, 0xff, False, 0x0, 0x0)
    _v_v65 = ((((_ld_rel(_v_v89, 1 * int((((((((((_uQ(_st, 39072)[0]) >> 24) & 0xff)) ^ (91)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _v_v62 = ((((_ld_rel(_v_v89, 1 * int((((((((((((_uI(_st, 39184)[0]) >> 16) & 0xff)) & 0xff)) ^ (160)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _v_v66 = (_ixor(_isub((((((((_v_v66) & 0xffffffff)) - (((((((2) * (((_v_v66) & 0xff))) & 0xffffffff)) & (62)) & 0xffffffff))) & 0xffffffff)) << ((16) & 63)), 48300032), 4246667264)) & 0xffffffff
    _v_v103 = ((_ixor(_isub((((((_v_v99) - (((((((2) * (((_v_v99) & 0xffff))) & 0xffffffff)) & (422)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 1019620608), 3275346688)) & 0xffffffff)
    _v_v66 = (_ior(_ixor(_iadd(_isub(_v_v66, _iand(_imul(2, _v_v66), 1437204480)), 718638000), 718638000), (((((((((_v_v103) - (((((((2) * (_v_v103)) & 0xffffffff)) & (958158336)) & 0xffffffff))) & 0xffffffff)) + (479079171)) & 0xffffffff)) ^ (479079171)) & 0xffffffff))) & 0xffffffff
    _v_v89 = _lo_assign(_v_v89, _iadd(_isub(_v_v66, _iand(_imul(2, _v_v66), 529380906)), 264690453), 0, False, 0)
    _v_v60 = ((((_ld_rel(_v_v102, 1 * int((((((((((((_uI(_st, 39296)[0]) >> 16) & 0xff)) & 0xff)) ^ (141)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _v_v65 = (_ixor(_isub((((((((_v_v65) & 0xffffffff)) - (((((((2) * (((_v_v65) & 0xffff))) & 0xffffffff)) & (350)) & 0xffffffff))) & 0xffffffff)) << ((16) & 63)), 1733361664), 2561605632)) & 0xffffffff
    _v_v62 = (_ixor(_iadd((((((((_v_v62) & 0xffffffff)) - (((((((2) * (((_v_v62) & 0xff))) & 0xffffffff)) & (116)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 893139456), 893139456)) & 0xffffffff
    _v_v66 = (_ior(_ixor(_iadd(_isub(_v_v65, _iand(_imul(2, _v_v65), 2297298944)), 1148661658), 1148661658), _ixor(_iadd(_isub(_v_v62, _iand(_imul(2, _v_v62), 3867380736)), 1933690530), 1933690530))) & 0xffffffff
    _v_v104 = _cs32(_iadd(_isub(_v_v66, _iand(_imul(2, _v_v66), 1322153136)), 661076568))
    _v_v60 = (_ixor(_iadd((((((((_v_v60) & 0xffffffff)) - (((((((2) * (((_v_v60) & 0xffff))) & 0xffffffff)) & (366)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 1655944960), 1655944960)) & 0xffffffff
    _v_v60 = (_ior(_ixor(_iadd(_isub(_ixor(_isub(((_v_v100) << ((16) & 63)), 260440064), 4034527232), _iand(_imul(2, _ixor(_isub(((_v_v100) << ((16) & 63)), 260440064), 4034527232)), 4221173760)), 2110637125), 2110637125), _ixor(_iadd(_isub(_v_v60, _iand(_imul(2, _v_v60), 555346432)), 277673329), 277673329))) & 0xffffffff
    _v_v66 = (_ior((((_uI(_st, 40752)[0]) ^ (518750895)) & 0xffffffff), _ixor(_iadd(_isub(_bxor(_uQ(_st, 39432)[0], 77), ((((((2) * ((((_cast_dyn(_uQ(_st, 39432)[0], 1, 0xff, False, 0x80, 0x100)) ^ (77)) & 0xffffffff))) & 0xffffffff)) & (52)) & 0xffffffff)), 453793050), 453793050))) & 0xffffffff
    _v_v105 = _cs32(_ior(_ixor(_iadd(_isub(_v_v60, _iand(_imul(2, _v_v60), 2658340426)), 1329170213), 1329170213), _ixor(_iadd(_isub(_bxor(_uQ(_st, 40416)[0], 77), (((2) * (((((((_cast_dyn(_uQ(_st, 40416)[0], 1, 0xff, False, 0x80, 0x100)) ^ (77)) & 0xffffffff)) & (122)) & 0xffffffff))) & 0xffffffff)), 1994411130), 1994411130)))
    _v_v65 = ((((_ld_rel(_v_v102, 1 * int(_iadd(_bxor(_uQ(_st, 40848)[0], 117), 14400)), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _v_v65 = (_ior((((_uI(_st, 40720)[0]) ^ (633204336)) & 0xffffffff), _ixor(_iadd(_isub(_v_v65, ((((((2) * (((_v_v65) & 0xffff))) & 0xffffffff)) & (330)) & 0xffffffff)), 2122795941), 2122795941))) & 0xffffffff
    _pI(_st, 39432, (_iadd(_isub(_v_v65, _iand(_imul(2, _v_v65), 4123447516)), 2061723758)) & 0xffffffff)
    _v_v65 = (_ior((((_v_v101) ^ (2038257338)) & 0xffffffff), _bxor(_badd(_bsub(_uQ(_st, 38920)[0], ((((((2) * (_cast_dyn(_uQ(_st, 38920)[0], 1, 0xff, False, 0x80, 0x100))) & 0xffffffff)) & (38)) & 0xffffffff)), 122663443), 122663443))) & 0xffffffff
    _v_v65 = (_ixor(_isub((((((((_v_v65) & 0xffffffff)) - (((((((2) * (((_v_v65) & 0xffffffff))) & 0xffffffff)) & (6410718)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 1326911744), 2968055552)) & 0xffffffff
    _pI(_st, 40848, (_iadd(_isub(_v_v65, _iand(_imul(2, _v_v65), 1206139904)), 603070058)) & 0xffffffff)
    _v_v65 = ((((_ld_rel(_v_v102, 1 * int((((((((((((_uI(_st, 40696)[0]) >> 16) & 0xff)) & 0xff)) ^ (205)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _v_v106 = _cs32(((((((_ld_rel(_v_v102, 1 * int((((((((((((_uI(_st, 39312)[0]) >> 16) & 0xff)) & 0xff)) ^ (222)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff)) - ((((2) * (((((((_ld_rel(_v_v102, 1 * int((((((((((((_uI(_st, 39312)[0]) >> 16) & 0xff)) & 0xff)) ^ (222)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff)) & (74)) & 0xffffffff))) & 0xffffffff))) & 0xffffffff))
    _v_v60 = (_ior((((_cast_dyn(_v_v89, 4, 0xffffffff, False, 0x80000000, 0x100000000)) ^ (264690453)) & 0xffffffff), _ixor(_iadd(_isub(_bxor(_uQ(_st, 39168)[0], 77), ((((((2) * ((((_cast_dyn(_uQ(_st, 39168)[0], 1, 0xff, False, 0x80, 0x100)) ^ (77)) & 0xffffffff))) & 0xffffffff)) & (116)) & 0xffffffff)), 1160732730), 1160732730))) & 0xffffffff
    _v_v45 = _lo_assign(_v_v45, (-((((_ld_rel(_v_v102, 1 * int((((((((((((_uI(_st, 39520)[0]) >> 16) & 0xff)) & 0xff)) ^ (227)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff))), 0, False, 0)
    _v_v60 = (_ixor(_iadd((((((((_v_v60) & 0xffffffff)) - (((((((2) * (((_v_v60) & 0xffffffff))) & 0xffffffff)) & (939198)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 120217344), 120217344)) & 0xffffffff
    _v_v107 = _cs32(_ixor(_iadd((((((_v_v95) - (((((((2) * (_v_v95)) & 0xffffffff)) & (1008646)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 129106688), 129106688))
    _v_v78 = _lo_assign(_v_v78, _isub((((((_cast_dyn(_v_v78, 4, 0xffffffff, False, 0x80000000, 0x100000000)) - (((((((2) * (_cast_dyn(_v_v78, 1, 0xff, False, 0x80, 0x100))) & 0xffffffff)) & (36)) & 0xffffffff))) & 0xffffffff)) << ((16) & 63)), 971898880), 0, True, 0)
    _v_v65 = (_ixor(_isub((((((((_v_v65) & 0xffffffff)) - (((((((2) * (((_v_v65) & 0xff))) & 0xffffffff)) & (94)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 2008797440), 2286169856)) & 0xffffffff
    _v_v65 = (_ior(_ixor(_iadd(_iadd(_imul((-(2)), _ixor(_iand(_bxor(_v_v78, 3323068416), 971112448), _band(_v_v78, 10485760))), _bxor(_v_v78, 3323068416)), 960670717), 960670717), _ixor(_iadd(_isub(_v_v65, _iand(_imul(2, _v_v65), 650868736)), 325434541), 325434541))) & 0xffffffff
    _v_v78 = _lo_assign(_v_v78, _ior(_ixor(_iadd(_isub(_v_v65, _iand(_imul(2, _v_v65), 2003613158)), 1001806579), 1001806579), _ixor(_iadd(_isub(_bxor(_uQ(_st, 40656)[0], 77), ((((((2) * ((((_cast_dyn(_uQ(_st, 40656)[0], 1, 0xff, False, 0x80, 0x100)) ^ (77)) & 0xffffffff))) & 0xffffffff)) & (58)) & 0xffffffff)), 342910749), 342910749)), 0, True, 0)
    _v_v108 = ((_ixor(_isub((((((_v_v105) - (((((((2) * (_v_v105)) & 0xffffffff)) & (12351796)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 566453760), 3728513536)) & 0xffffffff)
    _v_v65 = (_ior(_ixor(_iadd(_isub(_v_v60, _iand(_imul(2, _v_v60), 4266675712)), 2133338032), 2133338032), _ixor(_iadd(_iadd(_imul((-(2)), ((((((_ld_rel(_v_v102, 1 * int(_iadd(_bxor(_uQ(_st, 39336)[0], 220), 14400)), 1)) ^ (77)) & 0xffffffff)) & (64)) & 0xffffffff)), (((_ld_rel(_v_v102, 1 * int(_iadd(_bxor(_uQ(_st, 39336)[0], 220), 14400)), 1)) ^ (77)) & 0xffffffff)), 1160190272), 1160190272))) & 0xffffffff
    _pI(_st, 39336, (_iadd(_isub(_v_v65, _iand(_imul(2, _v_v65), 3885114468)), 1942557234)) & 0xffffffff)
    _v_v81 = _lo_assign(_v_v81, _ixor(_isub((((((_cast_dyn(_v_v81, 4, 0xffffffff, False, 0x80000000, 0x100000000)) - (((((((2) * (_cast_dyn(_v_v81, 1, 0xff, False, 0x80, 0x100))) & 0xffffffff)) & (12)) & 0xffffffff))) & 0xffffffff)) << ((16) & 63)), 1442447360), 2852519936), 0, False, 0)
    _v_v80 = _lo_assign(_v_v80, _ixor(_iadd((((((_cast_dyn(_v_v80, 4, 0xffffffff, False, 0x80000000, 0x100000000)) - (((((((2) * (_cast_dyn(_v_v80, 2, 0xffff, False, 0x8000, 0x10000))) & 0xffffffff)) & (356)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 832025088), 832025088), 0, False, 0)
    _v_v60 = (((((((((((((_cast_dyn(_v_v81, 4, 0xffffffff, False, 0x80000000, 0x100000000)) - (((((((2) * (_cast_dyn(_v_v81, 4, 0xffffffff, False, 0x80000000, 0x100000000))) & 0xffffffff)) & (399507456)) & 0xffffffff))) & 0xffffffff)) + (199802032)) & 0xffffffff)) ^ (199802032)) & 0xffffffff)) | ((((((((((_cast_dyn(_v_v80, 4, 0xffffffff, False, 0x80000000, 0x100000000)) - (((((((2) * (_cast_dyn(_v_v80, 4, 0xffffffff, False, 0x80000000, 0x100000000))) & 0xffffffff)) & (1472766464)) & 0xffffffff))) & 0xffffffff)) + (736383433)) & 0xffffffff)) ^ (736383433)) & 0xffffffff))) & 0xffffffff)) & 0xffffffff
    _v_v65 = ((((_ld_rel(_v_v102, 1 * int(_iadd(_bxor(_uQ(_st, 40672)[0], 192), 14400)), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _v_v65 = (_ior((((_uI(_st, 40712)[0]) ^ (1945202324)) & 0xffffffff), _ixor(_iadd(_isub(_v_v65, ((((((2) * (((_v_v65) & 0xff))) & 0xffffffff)) & (22)) & 0xffffffff)), 1262220299), 1262220299))) & 0xffffffff
    _pI(_st, 39520, (_iadd(_isub(_v_v65, _iand(_imul(2, _v_v65), 1803663306)), 901831653)) & 0xffffffff)
    _v_v65 = (_ior((((_v_v104) ^ (661076568)) & 0xffffffff), _ixor(_iadd(_isub(_bxor(_uQ(_st, 39232)[0], 77), ((((((2) * ((((_cast_dyn(_uQ(_st, 39232)[0], 1, 0xff, False, 0x80, 0x100)) ^ (77)) & 0xffffffff))) & 0xffffffff)) & (10)) & 0xffffffff)), 1995663877), 1995663877))) & 0xffffffff
    _v_v62 = ((((_ld_rel(_v_v102, 1 * int((((((((((((_uI(_st, 39416)[0]) >> 16) & 0xff)) & 0xff)) ^ (42)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _v_v109 = _cs32(_ior(_ixor(_iadd(_isub(_v_v60, _iand(_imul(2, _v_v60), 2286429606)), 1143214803), 1143214803), _ixor(_iadd(_isub(_bxor(_uQ(_st, 39264)[0], 77), ((((((2) * ((((_cast_dyn(_uQ(_st, 39264)[0], 1, 0xff, False, 0x80, 0x100)) ^ (77)) & 0xffffffff))) & 0xffffffff)) & (74)) & 0xffffffff)), 1515496997), 1515496997)))
    _v_v60 = ((((_ld_rel(_v_v102, 1 * int(_iadd(_bxor(_uQ(_st, 39568)[0], 86), 14400)), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _v_v60 = (_ior((((((((((_v_v108) - (((((((2) * (_v_v108)) & 0xffffffff)) & (153422848)) & 0xffffffff))) & 0xffffffff)) + (76711636)) & 0xffffffff)) ^ (76711636)) & 0xffffffff), _ixor(_iadd(_isub(_v_v60, ((((((2) * (((_v_v60) & 0xffff))) & 0xffffffff)) & (328)) & 0xffffffff)), 677530788), 677530788))) & 0xffffffff
    _pI(_st, 39416, (_iadd(_isub(_v_v60, _iand(_imul(2, _v_v60), 1610864910)), 805432455)) & 0xffffffff)
    _v_v62 = (_ixor(_iadd((((((((_v_v62) & 0xffffffff)) - (((((((2) * (((_v_v62) & 0xffff))) & 0xffffffff)) & (430)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 1303500544), 1303500544)) & 0xffffffff
    _v_v60 = (_ior(_ixor(_iadd(_isub((((((_ld_rel(_v_v102, 1 * int((((((((((_uQ(_st, 39440)[0]) >> 24) & 0xff)) ^ (77)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff)) << ((16) & 63)), _iand((((((_ld_rel(_v_v102, 1 * int((((((((((_uQ(_st, 39440)[0]) >> 24) & 0xff)) ^ (77)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff)) << ((17) & 63)), 27131904)), 1020215012), 1020215012), _ixor(_iadd(_isub(_v_v62, _iand(_imul(2, _v_v62), 3084150784)), 1542075600), 1542075600))) & 0xffffffff
    _v_v110 = _cs32(((((((_ld_rel(_v_v102, 1 * int((((((((((_uQ(_st, 39208)[0]) >> 24) & 0xff)) ^ (81)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff)) - ((((2) * (((((((_ld_rel(_v_v102, 1 * int((((((((((_uQ(_st, 39208)[0]) >> 24) & 0xff)) ^ (81)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff)) & (123)) & 0xffffffff))) & 0xffffffff))) & 0xffffffff))
    _v_v111 = _coerce_dyn(_v_v102, 0xff, False, 0x0, 0x0)
    _v_v62 = (_ior((((_uI(_st, 40848)[0]) ^ (603070058)) & 0xffffffff), _ixor(_iadd(_iadd(_imul((-(2)), ((((((_ld_rel(_v_v102, 1 * int(_iadd(_bxor(_uQ(_st, 40880)[0], 210), 14400)), 1)) ^ (77)) & 0xffffffff)) & (85)) & 0xffffffff)), (((_ld_rel(_v_v102, 1 * int(_iadd(_bxor(_uQ(_st, 40880)[0], 210), 14400)), 1)) ^ (77)) & 0xffffffff)), 2119925589), 2119925589))) & 0xffffffff
    _pI(_st, 39440, (_iadd(_isub(_v_v62, _iand(_imul(2, _v_v62), 1844621556)), 922310778)) & 0xffffffff)
    _v_v62 = (_ior((((((((((_v_v107) - (((((((2) * (_v_v107)) & 0xffffffff)) & (3605871616)) & 0xffffffff))) & 0xffffffff)) + (1802935959)) & 0xffffffff)) ^ (1802935959)) & 0xffffffff), _ixor(_iadd(_iadd(_imul((-(2)), ((((((_ld_rel(_v_v102, 1 * int(_iadd(_bxor(_uQ(_st, 40864)[0], 101), 14400)), 1)) ^ (77)) & 0xffffffff)) & (95)) & 0xffffffff)), (((_ld_rel(_v_v102, 1 * int(_iadd(_bxor(_uQ(_st, 40864)[0], 101), 14400)), 1)) ^ (77)) & 0xffffffff)), 812157023), 812157023))) & 0xffffffff
    _pI(_st, 39568, (_iadd(_isub(_v_v62, _iand(_imul(2, _v_v62), 2730608792)), 1365304396)) & 0xffffffff)
    _v_v62 = (_ior(_ixor(_iadd(_isub(_v_v60, _iand(_imul(2, _v_v60), 253049892)), 126524946), 126524946), _ixor(_iadd(_isub(_bxor(_uQ(_st, 39592)[0], 77), (((2) * (((((((_cast_dyn(_uQ(_st, 39592)[0], 1, 0xff, False, 0x80, 0x100)) ^ (77)) & 0xffffffff)) & (105)) & 0xffffffff))) & 0xffffffff)), 470421865), 470421865))) & 0xffffffff
    _v_v78 = _lo_assign(_v_v78, _ixor(_isub((((((_cast_dyn(_v_v78, 4, 0xffffffff, False, 0x80000000, 0x100000000)) - (((((((2) * (_cast_dyn(_v_v78, 4, 0xffffffff, False, 0x80000000, 0x100000000))) & 0xffffffff)) & (12848832)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 502833152), 3792134144), 0, True, 0)
    _st_st_any(8120, 40864, 4, _badd(_bsub(_v_v78, _iand(_bmul(2, _v_v78), 474628608)), 237314365))
    _v_v60 = (_ior((((_uI(_st, 40784)[0]) ^ (1734402636)) & 0xffffffff), _ixor(_iadd(_iadd(_imul((-(2)), ((((((_ld_rel(_v_v102, 1 * int(_iadd(_bxor(_uQ(_st, 40872)[0], 249), 14400)), 1)) ^ (77)) & 0xffffffff)) & (113)) & 0xffffffff)), (((_ld_rel(_v_v102, 1 * int(_iadd(_bxor(_uQ(_st, 40872)[0], 249), 14400)), 1)) ^ (77)) & 0xffffffff)), 1284717681), 1284717681))) & 0xffffffff
    _pI(_st, 39592, (_iadd(_isub(_v_v60, _iand(_imul(2, _v_v60), 3366304350)), 1683152175)) & 0xffffffff)
    _v_v80 = _lo_assign(_v_v80, _ixor(_iadd(((_cast_dyn(_uQ(_st, 40728)[0], 4, 0xffffffff, False, 0x80000000, 0x100000000)) << ((8) & 63)), 905666560), 905666560), 0, False, 0)
    _pI(_st, 40880, (((((((_cast_dyn(_v_v80, 4, 0xffffffff, False, 0x80000000, 0x100000000)) - (((((((2) * (_cast_dyn(_v_v80, 4, 0xffffffff, False, 0x80000000, 0x100000000))) & 0xffffffff)) & (3381057536)) & 0xffffffff))) & 0xffffffff)) + (1690528921)) & 0xffffffff)) & 0xffffffff)
    _v_v66 = (_ixor(_isub((((((((_v_v66) & 0xffffffff)) - (((((((2) * (((_v_v66) & 0xffffffff))) & 0xffffffff)) & (16694962)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 10528512), 4284438784)) & 0xffffffff
    _pI(_st, 40784, (_iadd(_isub(_v_v66, _iand(_imul(2, _v_v66), 2523532288)), 1261766319)) & 0xffffffff)
    _v_v78 = _lo_assign(_v_v78, (((_uI(_st, 40816)[0]) + (264110325)) & 0xffffffff), 0, True, 0)
    _st_st_any(8072, 40816, 4, _v_v78)
    _v_v60 = ((((_ld_rel(_v_v102, 1 * int((((((((((_v_v78) >> 24) & 0xff)) ^ (15)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _v_v62 = (_ixor(_iadd((((((((_v_v62) & 0xffffffff)) - (((((((2) * (((_v_v62) & 0xffffffff))) & 0xffffffff)) & (4637814)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 593640192), 593640192)) & 0xffffffff
    _pI(_st, 40872, (_iadd(_isub(_v_v62, _iand(_imul(2, _v_v62), 3246124544)), 1623062495)) & 0xffffffff)
    _v_v62 = (_ixor(_isub(((_cast_dyn(_ld_st8(7960, 40704), 4, 0xffffffff, False, 0x80000000, 0x100000000)) << ((16) & 63)), 2092957696), 2202009600)) & 0xffffffff
    _v_v62 = (_ior(_ixor(_iadd(_isub(_v_v62, _iand(_imul(2, _v_v62), 2889351168)), 1444715353), 1444715353), _ixor(_iadd(_isub(_ixor(_iadd(((_v_v106) << ((8) & 63)), 1961118208), 1961118208), _iand(_imul(2, _ixor(_iadd(((_v_v106) << ((8) & 63)), 1961118208), 1961118208)), 3585529344)), 1792764744), 1792764744))) & 0xffffffff
    _v_v78 = _lo_assign(_v_v78, (((_ld_rel(_v_v102, 1 * int((((((((((_v_v78) >> 16) & 0xff)) ^ (190)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff), 0, True, 0)
    _v_v66 = ((((_ld_rel(_v_v102, 1 * int((((((((((_uQ(_st, 39240)[0]) >> 24) & 0xff)) ^ (54)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _v_v65 = (_ixor(_isub((((((((_v_v65) & 0xffffffff)) - (((((((2) * (((_v_v65) & 0xffffffff))) & 0xffffffff)) & (6795430)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 1277668608), 3017298688)) & 0xffffffff
    _v_v102 = _lo_assign(_v_v102, _iadd(_isub(_v_v65, _iand(_imul(2, _v_v65), 2568893440)), 1284446806), 0, False, 0)
    _v_v112 = _cs32((((_ld_rel(_v_v111, 1 * int((((((((((_uQ(_st, 39360)[0]) >> 24) & 0xff)) ^ (89)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff))
    _v_v60 = (_ixor(_isub((((((((_v_v60) & 0xffffffff)) - (((((((2) * (((_v_v60) & 0xffff))) & 0xffffffff)) & (316)) & 0xffffffff))) & 0xffffffff)) << ((16) & 63)), 1935802368), 2359164928)) & 0xffffffff
    _v_v78 = _lo_assign(_v_v78, _ixor(_isub(((_isub(_cast_dyn(_v_v78, 4, 0xffffffff, False, 0x80000000, 0x100000000), _imul(2, _band(_v_v78, 91)))) << ((8) & 63)), 1240442112), 3054525184), 0, True, 0)
    _v_v60 = (_ior(_ixor(_iadd(_isub(_v_v60, _iand(_imul(2, _v_v60), 4063887360)), 2032002091), 2032002091), _bxor(_badd(_bsub(_v_v78, _iand(_bmul(2, _v_v78), 460241920)), 230121067), 230121067))) & 0xffffffff
    _v_v113 = _cs32(_iadd(_isub(_v_v60, _iand(_imul(2, _v_v60), 2174895608)), 1087447804))
    _v_v65 = (_ixor(_isub(((_cast_dyn(_uQ(_st, 40768)[0], 4, 0xffffffff, False, 0x80000000, 0x100000000)) << ((16) & 63)), 2118189056), 2176778240)) & 0xffffffff
    _v_v78 = _lo_assign(_v_v78, _ior(_ixor(_iadd(_isub(_v_v65, _iand(_imul(2, _v_v65), 4054843392)), 2027482862), 2027482862), _ixor(_iadd(_isub(_ixor(_iadd(((_cast_dyn(_v_v45, 4, 0xffffffff, False, 0x80000000, 0x100000000)) << ((8) & 63)), 2120744704), 2120744704), _iand(_imul(2, _ixor(_iadd(((_cast_dyn(_v_v45, 4, 0xffffffff, False, 0x80000000, 0x100000000)) << ((8) & 63)), 2120744704), 2120744704)), 2071404544)), 1035702309), 1035702309)), 0, True, 0)
    _v_v45 = _lo_assign(_v_v45, _badd(_bsub(_v_v78, _iand(_bmul(2, _v_v78), 1401149376)), 700574688), 0, False, 0)
    _v_v81 = _lo_assign(_v_v81, ((((((_ld_rel(_v_v111, 1 * int((((((((((_uQ(_st, 39320)[0]) >> 24) & 0xff)) ^ (54)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff)) - ((((2) * (((((((_ld_rel(_v_v111, 1 * int((((((((((_uQ(_st, 39320)[0]) >> 24) & 0xff)) ^ (54)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff)) & (110)) & 0xffffffff))) & 0xffffffff))) & 0xffffffff), 0, False, 0)
    _v_v78 = _lo_assign(_v_v78, (((_ld_rel(_v_v111, 1 * int((((((((((((_uI(_st, 39256)[0]) >> 16) & 0xff)) & 0xff)) ^ (79)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff), 0, True, 0)
    _v_v65 = (_ior(_ixor(_iadd(_isub(_v_v62, _iand(_imul(2, _v_v62), 3512752590)), 1756376295), 1756376295), _ixor(_iadd(_isub(_bxor(_uQ(_st, 39496)[0], 77), ((((((2) * ((((_cast_dyn(_uQ(_st, 39496)[0], 1, 0xff, False, 0x80, 0x100)) ^ (77)) & 0xffffffff))) & 0xffffffff)) & (42)) & 0xffffffff)), 1104527637), 1104527637))) & 0xffffffff
    _v_v80 = _lo_assign(_v_v80, (((_ld_rel(_v_v111, 1 * int((((((((((((_uI(_st, 39408)[0]) >> 16) & 0xff)) & 0xff)) ^ (150)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff), 0, False, 0)
    _v_v66 = (_isub((((((((_v_v66) & 0xffffffff)) - (((((((2) * (((_v_v66) & 0xffff))) & 0xffffffff)) & (340)) & 0xffffffff))) & 0xffffffff)) << ((16) & 63)), 2052456448)) & 0xffffffff
    _v_v80 = _lo_assign(_v_v80, _ixor(_isub((((((_cast_dyn(_v_v80, 4, 0xffffffff, False, 0x80000000, 0x100000000)) - (((((((2) * (_cast_dyn(_v_v80, 1, 0xff, False, 0x80, 0x100))) & 0xffffffff)) & (74)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 2069158656), 2225808640), 0, False, 0)
    _v_v66 = (_ior(_ixor(_iadd(_iadd(_imul((-(2)), _ixor(_iand(_v_v66, 5308416), _iand(_ixor(_v_v66, 2242510848), 2144534528))), _ixor(_v_v66, 2242510848)), 528671610), 528671610), (((((((((_cast_dyn(_v_v80, 4, 0xffffffff, False, 0x80000000, 0x100000000)) - (((((((2) * (_cast_dyn(_v_v80, 4, 0xffffffff, False, 0x80000000, 0x100000000))) & 0xffffffff)) & (2484706816)) & 0xffffffff))) & 0xffffffff)) + (1242353607)) & 0xffffffff)) ^ (1242353607)) & 0xffffffff))) & 0xffffffff
    _v_v62 = (_iadd(_isub(_v_v66, _iand(_imul(2, _v_v66), 433521956)), 216760978)) & 0xffffffff
    _v_v60 = ((((_ld_rel(_v_v111, 1 * int(_iadd(_bxor(_uQ(_st, 39576)[0], 52), 14400)), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _v_v60 = (_ior((((_cast_dyn(_v_v102, 4, 0xffffffff, False, 0x80000000, 0x100000000)) ^ (1284446806)) & 0xffffffff), _ixor(_iadd(_isub(_v_v60, ((((((2) * (((_v_v60) & 0xffff))) & 0xffffffff)) & (460)) & 0xffffffff)), 565785062), 565785062))) & 0xffffffff
    _pI(_st, 39576, (_iadd(_isub(_v_v60, _iand(_imul(2, _v_v60), 1148790202)), 574395101)) & 0xffffffff)
    _v_v65 = (_ixor(_isub((((((((_v_v65) & 0xffffffff)) - (((((((2) * (((_v_v65) & 0xffffffff))) & 0xffffffff)) & (10650266)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 784249600), 3510717696)) & 0xffffffff
    _pI(_st, 40848, (_iadd(_isub(_v_v65, _iand(_imul(2, _v_v65), 3423833088)), 1711916577)) & 0xffffffff)
    _v_v66 = (((((((_v_v113) ^ (1087447804)) & 0xffffffff)) | (((((((610807807) - ((((_ld_rel(_v_v111, 1 * int(((((((((_uI(_st, 40816)[0]) >> 8) & 0xff)) & 0xff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff))) & 0xffffffff)) ^ (610807807)) & 0xffffffff))) & 0xffffffff)) & 0xffffffff
    _v_v65 = ((((_ld_rel(_v_v111, 1 * int(_iadd(_bxor(_uQ(_st, 40800)[0], 219), 14400)), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _v_v65 = (_ior((((_uI(_st, 40784)[0]) ^ (1261766319)) & 0xffffffff), _ixor(_iadd(_isub(_v_v65, ((((((2) * (((_v_v65) & 0xffff))) & 0xffffffff)) & (434)) & 0xffffffff)), 1182610649), 1182610649))) & 0xffffffff
    _pI(_st, 39496, (_iadd(_isub(_v_v65, _iand(_imul(2, _v_v65), 2233770050)), 1116885025)) & 0xffffffff)
    _v_v114 = ((_ixor(_isub((((((_v_v109) - (((((((2) * (_v_v109)) & 0xffffffff)) & (421750)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 2093499648), 2201467648)) & 0xffffffff)
    _v_v65 = ((((_ld_rel(_v_v111, 1 * int(_iadd(_bxor(_uQ(_st, 39528)[0], 202), 14400)), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _v_v80 = _lo_assign(_v_v80, (((_uI(_st, 40872)[0]) ^ (1623062495)) & 0xffffffff), 0, False, 0)
    _v_v115 = ((((((((((_v_v65) & 0xffffffff)) - (((((((2) * (((_v_v65) & 0xff))) & 0xffffffff)) & (2)) & 0xffffffff))) & 0xffffffff)) + (802212353)) & 0xffffffff)) & 0xffffffffffffffff)
    _pQ(_st, 40872, (_v_v115) & 0xffffffffffffffff)
    _pQ(_st, 40784, ((((_cast_dyn(_v_v80, 4, 0xffffffff, False, 0x80000000, 0x100000000)) | ((((((_v_v115) & 0xffffffff)) ^ (802212353)) & 0xffffffff))) & 0xffffffff)) & 0xffffffffffffffff)
    _v_v80 = _lo_assign(_v_v80, _ior((((_cast_dyn(_v_v45, 4, 0xffffffff, False, 0x80000000, 0x100000000)) ^ (700574688)) & 0xffffffff), _ixor(_iadd(_isub(_bxor(_uQ(_st, 39480)[0], 77), ((((((2) * ((((_cast_dyn(_uQ(_st, 39480)[0], 1, 0xff, False, 0x80, 0x100)) ^ (77)) & 0xffffffff))) & 0xffffffff)) & (98)) & 0xffffffff)), 1178673), 1178673)), 0, False, 0)
    _v_v115 = (_ior(_ixor(_v_v62, 216760978), _ixor(_iadd(_isub(_bxor(_uQ(_st, 39448)[0], 77), ((((((2) * ((((_cast_dyn(_uQ(_st, 39448)[0], 1, 0xff, False, 0x80, 0x100)) ^ (77)) & 0xffffffff))) & 0xffffffff)) & (100)) & 0xffffffff)), 804039986), 804039986))) & 0xffffffff
    _v_v62 = ((((_ld_rel(_v_v111, 1 * int(_iadd(_bxor(_uQ(_st, 40840)[0], 174), 14400)), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _v_v65 = (_ior((((_uI(_st, 40808)[0]) ^ (1283791269)) & 0xffffffff), _ixor(_iadd(_isub(_v_v62, ((((((2) * (((_v_v62) & 0xffff))) & 0xffffffff)) & (468)) & 0xffffffff)), 210820074), 210820074))) & 0xffffffff
    _pI(_st, 39528, (_iadd(_isub(_v_v65, _iand(_imul(2, _v_v65), 3646084028)), 1823042014)) & 0xffffffff)
    _v_v115 = (_ixor(_iadd((((((((_v_v115) & 0xffffffff)) - (((((((2) * (((_v_v115) & 0xffffffff))) & 0xffffffff)) & (1771588)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 226763264), 226763264)) & 0xffffffff
    _v_v116 = _cs32(_iadd(_isub(_v_v115, _iand(_imul(2, _v_v115), 1410489856)), 705245142))
    _v_v66 = (_ixor(_isub((((((((_v_v66) & 0xffffffff)) - (((((((2) * (((_v_v66) & 0xffffffff))) & 0xffffffff)) & (1900078)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 1904273664), 2390693632)) & 0xffffffff
    _v_v45 = _lo_assign(_v_v45, _iadd(_isub(_v_v66, _iand(_imul(2, _v_v66), 3314883584)), 1657441890), 0, False, 0)
    _v_v65 = ((((_ld_rel(_v_v111, 1 * int((((((((((((_uI(_st, 39200)[0]) >> 16) & 0xff)) & 0xff)) ^ (43)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _v_v78 = _lo_assign(_v_v78, _ixor(_isub((((((_cast_dyn(_v_v78, 4, 0xffffffff, False, 0x80000000, 0x100000000)) - (((((((2) * (_cast_dyn(_v_v78, 2, 0xffff, False, 0x8000, 0x10000))) & 0xffffffff)) & (348)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 630804992), 3664162304), 0, True, 0)
    _v_v66 = (_ior(_ixor(_iadd(_isub(_ixor(_iadd(((_cast_dyn(_v_v81, 4, 0xffffffff, False, 0x80000000, 0x100000000)) << ((16) & 63)), 57540608), 57540608), _iand(_imul(2, _ixor(_iadd(((_cast_dyn(_v_v81, 4, 0xffffffff, False, 0x80000000, 0x100000000)) << ((16) & 63)), 57540608), 57540608)), 1891237888)), 945674825), 945674825), _bxor(_badd(_bsub(_v_v78, _iand(_bmul(2, _v_v78), 656920064)), 328460179), 328460179))) & 0xffffffff
    _v_v115 = (_iadd(_isub(_v_v66, _iand(_imul(2, _v_v66), 667824518)), 333912259)) & 0xffffffff
    _v_v65 = (_ixor(_isub((((((((_v_v65) & 0xffffffff)) - (((((((2) * (((_v_v65) & 0xffff))) & 0xffffffff)) & (310)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 1551983872), 2742983424)) & 0xffffffff
    _v_v65 = (_ior(_ixor(_iadd(_isub(_ixor(_iadd(((_v_v110) << ((16) & 63)), 561709056), 561709056), _iand(_imul(2, _ixor(_iadd(((_v_v110) << ((16) & 63)), 561709056), 561709056)), 1356201984)), 678135520), 678135520), _ixor(_iadd(_isub(_v_v65, _iand(_imul(2, _v_v65), 3356868608)), 1678434430), 1678434430))) & 0xffffffff
    _v_v66 = ((((_ld_rel(_v_v111, 1 * int((((((((((((_uI(_st, 39544)[0]) >> 16) & 0xff)) & 0xff)) ^ (47)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _v_v80 = _lo_assign(_v_v80, _ixor(_isub((((((_cast_dyn(_v_v80, 4, 0xffffffff, False, 0x80000000, 0x100000000)) - (((((((2) * (_cast_dyn(_v_v80, 4, 0xffffffff, False, 0x80000000, 0x100000000))) & 0xffffffff)) & (2843036)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 1783575040), 2511392256), 0, False, 0)
    _v_v81 = _lo_assign(_v_v81, ((((((_cast_dyn(_v_v80, 4, 0xffffffff, False, 0x80000000, 0x100000000)) - (((((((2) * (_cast_dyn(_v_v80, 4, 0xffffffff, False, 0x80000000, 0x100000000))) & 0xffffffff)) & (4130943488)) & 0xffffffff))) & 0xffffffff)) + (2065471992)) & 0xffffffff), 0, False, 0)
    _v_v117 = _cs32(_ixor(_iadd((((((_v_v112) - (((((((2) * (((_v_v112) & 0xff))) & 0xffffffff)) & (106)) & 0xffffffff))) & 0xffffffff)) << ((16) & 63)), 1295319040), 1295319040))
    _v_v66 = (_isub((((((((_v_v66) & 0xffffffff)) - (((((((2) * (((_v_v66) & 0xffff))) & 0xffffffff)) & (340)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 1506301440)) & 0xffffffff
    _v_v66 = (_ior((((((((((_v_v117) - (((((((2) * (_v_v117)) & 0xffffffff)) & (478543872)) & 0xffffffff))) & 0xffffffff)) + (239285709)) & 0xffffffff)) ^ (239285709)) & 0xffffffff), _ixor(_iadd(_isub(_ixor(_v_v66, 2788665856), _imul(2, _ixor(_iand(_v_v66, 541696), _iand(_ixor(_v_v66, 2788665856), 1308550656)))), 1295426267), 1295426267))) & 0xffffffff
    _v_v62 = (_ior(_ixor(_iadd(_isub(_v_v65, _iand(_imul(2, _v_v65), 2843758294)), 1421879147), 1421879147), _ixor(_iadd(_isub(_bxor(_uQ(_st, 39424)[0], 77), ((((((2) * ((((_cast_dyn(_uQ(_st, 39424)[0], 1, 0xff, False, 0x80, 0x100)) ^ (77)) & 0xffffffff))) & 0xffffffff)) & (42)) & 0xffffffff)), 1473096213), 1473096213))) & 0xffffffff
    _v_v62 = (_ixor(_iadd((((((((_v_v62) & 0xffffffff)) - (((((((2) * (((_v_v62) & 0xffffffff))) & 0xffffffff)) & (10062808)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 1288039424), 1288039424)) & 0xffffffff
    _v_v65 = (_iadd(_isub(_v_v62, _iand(_imul(2, _v_v62), 2569704448)), 1284852363)) & 0xffffffff
    _v_v62 = ((((_ld_rel(_v_v111, 1 * int(_iadd(_bxor(_uQ(_st, 39464)[0], 100), 14400)), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _v_v62 = (_ior((((((((((_v_v114) - (((((((2) * (_v_v114)) & 0xffffffff)) & (1268588544)) & 0xffffffff))) & 0xffffffff)) + (634294485)) & 0xffffffff)) ^ (634294485)) & 0xffffffff), _ixor(_iadd(_isub(_v_v62, ((((((2) * (((_v_v62) & 0xffff))) & 0xffffffff)) & (310)) & 0xffffffff)), 884731547), 884731547))) & 0xffffffff
    _pI(_st, 39544, (_iadd(_isub(_v_v62, _iand(_imul(2, _v_v62), 1899878782)), 949939391)) & 0xffffffff)
    _v_v62 = ((((_ld_rel(_v_v111, 1 * int(_iadd(_bxor(_uQ(_st, 40624)[0], 167), 14400)), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _v_v62 = (_ior((((_uI(_st, 40864)[0]) ^ (237314365)) & 0xffffffff), _ixor(_iadd(_isub(_v_v62, ((((((2) * (((_v_v62) & 0xff))) & 0xffffffff)) & (124)) & 0xffffffff)), 1410940222), 1410940222))) & 0xffffffff
    _pI(_st, 39480, (_iadd(_isub(_v_v62, _iand(_imul(2, _v_v62), 2383126358)), 1191563179)) & 0xffffffff)
    _v_v62 = (_ior(_ixor(_iadd(_isub(_v_v66, _iand(_imul(2, _v_v66), 1406478776)), 703239388), 703239388), _ixor(_iadd(_isub(_bxor(_uQ(_st, 39328)[0], 77), (((2) * (((((((_cast_dyn(_uQ(_st, 39328)[0], 1, 0xff, False, 0x80, 0x100)) ^ (77)) & 0xffffffff)) & (76)) & 0xffffffff))) & 0xffffffff)), 1246511180), 1246511180))) & 0xffffffff
    _v_v66 = ((((_ld_rel(_v_v111, 1 * int(_iadd(_bxor(_uQ(_st, 39392)[0], 154), 14400)), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _v_v66 = (_ior(_ixor(_v_v65, 1284852363), _ixor(_iadd(_isub(_v_v66, ((((((2) * (((_v_v66) & 0xffff))) & 0xffffffff)) & (420)) & 0xffffffff)), 629026258), 629026258))) & 0xffffffff
    _pI(_st, 39392, (_iadd(_isub(_v_v66, _iand(_imul(2, _v_v66), 2122803630)), 1061401815)) & 0xffffffff)
    _v_v65 = (_ior((((_v_v116) ^ (705245142)) & 0xffffffff), _ixor(_iadd(_iadd(_imul((-(2)), ((((((_ld_rel(_v_v111, 1 * int(_iadd(_bxor(_uQ(_st, 39608)[0], 195), 14400)), 1)) ^ (77)) & 0xffffffff)) & (112)) & 0xffffffff)), (((_ld_rel(_v_v111, 1 * int(_iadd(_bxor(_uQ(_st, 39608)[0], 195), 14400)), 1)) ^ (77)) & 0xffffffff)), 2109825648), 2109825648))) & 0xffffffff
    _pI(_st, 39328, (_iadd(_isub(_v_v65, _iand(_imul(2, _v_v65), 198830532)), 99415266)) & 0xffffffff)
    _v_v66 = (_ior(_ixor(_v_v115, 333912259), _ixor(_iadd(_isub(_bxor(_uQ(_st, 39016)[0], 77), ((((((2) * ((((_cast_dyn(_uQ(_st, 39016)[0], 1, 0xff, False, 0x80, 0x100)) ^ (77)) & 0xffffffff))) & 0xffffffff)) & (38)) & 0xffffffff)), 401968659), 401968659))) & 0xffffffff
    _v_v62 = (_ixor(_isub((((((((_v_v62) & 0xffffffff)) - (((((((2) * (((_v_v62) & 0xffffffff))) & 0xffffffff)) & (16736994)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 5148416), 4289818880)) & 0xffffffff
    _v_v65 = (_iadd(_isub(_v_v62, _iand(_imul(2, _v_v62), 1763556352)), 881778224)) & 0xffffffff
    _v_v115 = ((((_ld_rel(_v_v111, 1 * int((((((((((_uQ(_st, 39368)[0]) >> 24) & 0xff)) ^ (77)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _v_v62 = ((((_ld_rel(_v_v111, 1 * int(_iadd(_bxor(_uQ(_st, 40856)[0], 245), 14400)), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _v_v62 = (_ior((((_uI(_st, 40880)[0]) ^ (1690528921)) & 0xffffffff), _ixor(_iadd(_isub(_v_v62, ((((((2) * (((_v_v62) & 0xffff))) & 0xffffffff)) & (256)) & 0xffffffff)), 1598709888), 1598709888))) & 0xffffffff
    _pI(_st, 39368, (_iadd(_isub(_v_v62, _iand(_imul(2, _v_v62), 1439315448)), 719657724)) & 0xffffffff)
    _v_v62 = ((((_ld_rel(_v_v111, 1 * int((((((((((((_uI(_st, 39400)[0]) >> 16) & 0xff)) & 0xff)) ^ (71)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _v_v80 = _lo_assign(_v_v80, (((_ld_rel(_v_v111, 1 * int(_iadd(_bxor(_uQ(_st, 39584)[0], 187), 14400)), 1)) ^ (77)) & 0xffffffff), 0, False, 0)
    _v_v80 = _lo_assign(_v_v80, _ior(_ixor(_v_v65, 881778224), (((((((((_cast_dyn(_v_v80, 4, 0xffffffff, False, 0x80000000, 0x100000000)) - (((((((2) * (_cast_dyn(_v_v80, 2, 0xffff, False, 0x8000, 0x10000))) & 0xffffffff)) & (388)) & 0xffffffff))) & 0xffffffff)) + (710900930)) & 0xffffffff)) ^ (710900930)) & 0xffffffff)), 0, False, 0)
    _pI(_st, 39400, (((((((_cast_dyn(_v_v80, 4, 0xffffffff, False, 0x80000000, 0x100000000)) - (((((((2) * (_cast_dyn(_v_v80, 4, 0xffffffff, False, 0x80000000, 0x100000000))) & 0xffffffff)) & (2921723648)) & 0xffffffff))) & 0xffffffff)) + (1460861824)) & 0xffffffff)) & 0xffffffff)
    _v_v115 = (_ixor(_isub((((((((_v_v115) & 0xffffffff)) - (((((((2) * (((_v_v115) & 0xff))) & 0xffffffff)) & (6)) & 0xffffffff))) & 0xffffffff)) << ((16) & 63)), 436011008), 3858956288)) & 0xffffffff
    _v_v62 = (_ixor(_isub((((((((_v_v62) & 0xffffffff)) - (((((((2) * (((_v_v62) & 0xff))) & 0xffffffff)) & (6)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 760872192), 3534095104)) & 0xffffffff
    _v_v115 = (_ior(_ixor(_iadd(_isub(_v_v115, _iand(_imul(2, _v_v115), 3111649280)), 1555864147), 1555864147), _ixor(_iadd(_isub(_v_v62, _iand(_imul(2, _v_v62), 1575492096)), 787746160), 787746160))) & 0xffffffff
    _v_v65 = (_iadd(_isub(_v_v115, _iand(_imul(2, _v_v115), 3375370514)), 1687685257)) & 0xffffffff
    _v_v115 = ((((_ld_rel(_v_v111, 1 * int(_iadd(_bxor(_uQ(_st, 39720)[0], 106), 14400)), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _v_v115 = (_ior((((_uI(_st, 40848)[0]) ^ (1711916577)) & 0xffffffff), _ixor(_iadd(_isub(_v_v115, _iand(_imul(2, _v_v115), 4294967292)), 901356030), 901356030))) & 0xffffffff
    _pI(_st, 39424, (_iadd(_isub(_v_v115, _iand(_imul(2, _v_v115), 3938846720)), 1969423360)) & 0xffffffff)
    _v_v115 = (_ior(_ixor(_v_v65, 1687685257), _ixor(_iadd(_isub(_bxor(_ld_st8(6320, 39064), 77), ((((((2) * ((((_cast_dyn(_ld_st8(6320, 39064), 2, 0xffff, False, 0x8000, 0x10000)) ^ (77)) & 0xffffffff))) & 0xffffffff)) & (314)) & 0xffffffff)), 983103645), 983103645))) & 0xffffffff
    _v_v66 = (_ixor(_isub((((((((_v_v66) & 0xffffffff)) - (((((((2) * (((_v_v66) & 0xffffffff))) & 0xffffffff)) & (14902882)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 239914752), 4055052544)) & 0xffffffff
    _v_v65 = (_iadd(_isub(_v_v66, _iand(_imul(2, _v_v66), 139066880)), 69533659)) & 0xffffffff
    _v_v66 = ((((_ld_rel(_v_v111, 1 * int(((((((_st[40816]) ^ (245)) & 0xffffffff)) + (14400)) & 0xffffffff)), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _v_v66 = (_ior((((_cast_dyn(_v_v45, 4, 0xffffffff, False, 0x80000000, 0x100000000)) ^ (1657441890)) & 0xffffffff), _ixor(_iadd(_isub(_v_v66, ((((((2) * (((_v_v66) & 0xff))) & 0xffffffff)) & (50)) & 0xffffffff)), 949384217), 949384217))) & 0xffffffff
    _pI(_st, 39408, (_iadd(_isub(_v_v66, _iand(_imul(2, _v_v66), 4187114638)), 2093557319)) & 0xffffffff)
    _v_v66 = ((((_ld_rel(_v_v111, 1 * int(_iadd(_bxor(_uQ(_st, 39488)[0], 20), 14400)), 1)) ^ (77)) & 0xffffffff)) & 0xffffffff
    _v_v66 = (_ior(_ixor(_v_v65, 69533659), _ixor(_iadd(_isub(_v_v66, ((((((2) * (((_v_v66) & 0xffff))) & 0xffffffff)) & (414)) & 0xffffffff)), 2086557647), 2086557647))) & 0xffffffff
    _pI(_st, 39200, (_iadd(_isub(_v_v66, _iand(_imul(2, _v_v66), 2146624512)), 1073312256)) & 0xffffffff)
    _v_v65 = (_ior((((_cast_dyn(_v_v81, 4, 0xffffffff, False, 0x80000000, 0x100000000)) ^ (2065471992)) & 0xffffffff), _ixor(_iadd(_iadd(_imul((-(2)), ((((((_ld_rel(_v_v111, 1 * int(_iadd(_bxor(_uQ(_st, 39944)[0], 198), 14400)), 1)) ^ (77)) & 0xffffffff)) & (97)) & 0xffffffff)), (((_ld_rel(_v_v111, 1 * int(_iadd(_bxor(_uQ(_st, 39944)[0], 198), 14400)), 1)) ^ (77)) & 0xffffffff)), 960995681), 960995681))) & 0xffffffff
    _pI(_st, 39448, (_iadd(_isub(_v_v65, _iand(_imul(2, _v_v65), 2134262844)), 1067131422)) & 0xffffffff)
    _v_v115 = (_iadd((((((((_v_v115) & 0xffffffff)) - (((((((2) * (((_v_v115) & 0xffffffff))) & 0xffffffff)) & (12232426)) & 0xffffffff))) & 0xffffffff)) << ((8) & 63)), 1565750528)) & 0xffffffff
    _v_v118 = _cs32(_iadd(_isub(_ixor(_v_v115, 1565750528), _imul(2, _ixor(_iand(_ixor(_v_v115, 1565750528), 1196407552), _iand(_v_v115, 524288)))), 1195883275))
    _v_v80 = _lo_assign(_v_v80, _ixor(_isub((-(_iand((~(_cast_dyn(_uQ(_st, 40872)[0], 1, 0xff, False, 0x80, 0x100))), 2))), 1631067729), 483779021), 0, False, 0)
    _v_v65 = ((((_uI(_st, 38928)[0]) + (316474235)) & 0xffffffff)) & 0xffffffff
    _pI(_st, 40816, (_v_v65) & 0xffffffff)
    _pQ(_st, 39608, (((_v_v65) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 39944, (((_v_v65) & 0xffffffff)) & 0xffffffffffffffff)
    _pQ(_st, 39464, ((((_v_v65) >> 8) & 0xff)) & 0xffffffffffffffff)
    _v_v65 = ((((_uI(_st, 40008)[0]) + (1415860704)) & 0xffffffff)) & 0xffffffff
    _pQ(_st, 39488, ((((((_st[40008]) - (32)) & 0xffffffff)) & 0xff)) & 0xffffffffffffffff)
    _v_v45 = _lo_assign(_v_v45, _v_v65, 0, False, 0)
    _pQ(_st, 39720, (((_v_v65) & 0xffffffff)) & 0xffffffffffffffff)
    _pQ(_st, 39584, ((((_v_v65) >> 8) & 0xff)) & 0xffffffffffffffff)
    _pQ(_st, 40120, ((((_cast_dyn(_uQ(_st, 40120)[0], 4, 0xffffffff, False, 0x80000000, 0x100000000)) + (745873220)) & 0xffffffff)) & 0xffffffffffffffff)
    _v_a6 = _coerce_dyn(_v_v111, 0xff, False, 0x0, 0x0)
    _v_v119 = (((((_ld_rel(_v_v111, 9, 1)) ^ (35)) & 0xffffffff)) & 0xffffffffffffffff)
    _v_v120 = (((((_ld_rel(_v_v111, 12, 1)) ^ (35)) & 0xffffffff)) & 0xffffffffffffffff)
    _v_v121 = (((((_ld_rel(_v_v111, 13, 1)) ^ (35)) & 0xffffffff)) & 0xffffffffffffffff)
    _v_v62 = (_ld_rel(_v_v111, 14573, 1)) & 0xff
    _st[40584] = (_ixor(_v_v62, _ld_rel(_v_v111, 1 * int(((((((_mem_load(_v_v111, 1)) ^ (35)) & 0xffffffff)) + (16768)) & 0xffffffff)), 1))) & 0xff
    _v_v7 = (((((_ld_rel(_v_v111, 7, 1)) ^ (35)) & 0xffffffff)) & 0xffffffff)
    _v_v122 = (((((_ld_rel(_v_a6, 3, 1)) ^ (35)) & 0xffffffff)) & 0xffffffffffffffff)
    _v_v18 = (((((_ld_rel(_v_a6, 8, 1)) ^ (35)) & 0xffffffff)) & 0xffffffffffffffff)
    _st[40768] = (_ixor(_v_v62, _ld_rel(_v_a6, 1 * int(((((((_ld_rel(_v_a6, 15, 1)) ^ (35)) & 0xffffffff)) + (16768)) & 0xffffffff)), 1))) & 0xff
    _st[40728] = (_ixor(_v_v62, _ld_rel(_v_a6, 1 * int(_iadd(_v_v121, 16768)), 1))) & 0xff
    _v_v121 = (_bxor(_uQ(_st, 40784)[0], 3183472638)) & 0xffffffff
    _p = _Ptr('st', 8040); _mem_store(_p, 8, _cop_apply(3, _mem_load(_p, 8), 1035988990))
    _p = _Ptr('st', 8144); _mem_store(_p, 8, _cop_apply(5, _mem_load(_p, 8), 221))
    _st_st1i(7960, 40704, _ixor(_v_v62, _ld_rel(_v_a6, 1 * int(_iadd(_v_v18, 16768)), 1)))
    _v_v123 = (((((_ld_rel(_v_a6, 2, 1)) ^ (35)) & 0xffffffff)) & 0xffffffffffffffff)
    _v_v124 = (((((_ld_rel(_v_a6, 11, 1)) ^ (35)) & 0xffffffff)) & 0xffffffffffffffff)
    _st[40720] = (_ixor(_v_v62, _ld_rel(_v_a6, 1 * int(_iadd(_v_v120, 16768)), 1))) & 0xff
    _st[40752] = (_ixor(_v_v62, _ld_rel(_v_a6, 1 * int(_iadd(_v_v119, 16768)), 1))) & 0xff
    _st_st1i(7224, 39968, _ixor(_v_v62, _ld_rel(_v_a6, 1 * int(_iadd(_v_v122, 16768)), 1)))
    _st[40608] = (_ixor(_v_v62, _ld_rel(_v_a6, 1 * int(((((((_ld_rel(_v_a6, 4, 1)) ^ (35)) & 0xffffffff)) + (16768)) & 0xffffffff)), 1))) & 0xff
    _v_v125 = (((((_ld_rel(_v_a6, 6, 1)) ^ (35)) & 0xffffffff)) & 0xffffffffffffffff)
    _v_v126 = (((((_ld_rel(_v_a6, 5, 1)) ^ (35)) & 0xffffffff)) & 0xffffffffffffffff)
    _st[40672] = (_ixor(_v_v62, _mem_load(_badd(_badd(_v_v7, _cast_dyn(_v_a6, 8, 0xffffffffffffffff, False, 0x8000000000000000, 0x10000000000000000)), 16768), 1))) & 0xff
    _v_v18 = (_ixor(_v_v62, _ld_rel(_v_a6, 1 * int(_iadd(_v_v126, 16768)), 1))) & 0xff
    _v_v127 = (((((_ld_rel(_v_a6, 10, 1)) ^ (35)) & 0xffffffff)) & 0xffffffffffffffff)
    _st[40736] = (_ixor(_v_v62, _ld_rel(_v_a6, 1 * int(_iadd(_v_v125, 16768)), 1))) & 0xff
    _st[40560] = (_ixor(_v_v62, _ld_rel(_v_a6, 1 * int(((((((_ld_rel(_v_a6, 1, 1)) ^ (35)) & 0xffffffff)) + (16768)) & 0xffffffff)), 1))) & 0xff
    _st[40680] = (_ixor(_v_v62, _ld_rel(_v_a6, 1 * int(_iadd(_v_v123, 16768)), 1))) & 0xff
    _st[40696] = (_ixor(_v_v62, _ld_rel(_v_a6, 1 * int(_iadd(_v_v124, 16768)), 1))) & 0xff
    _v_v80 = _lo_assign(_v_v80, _iadd(_iadd(_iadd(_v_v121, _bmul(2, _uQ(_st, 40784)[0])), (((4) * (_bcmp(10, (((_cast_dyn(_v_v80, 4, 0xffffffff, False, 0x80000000, 0x100000000)) - (((((((2) * (_cast_dyn(_v_v80, 4, 0xffffffff, False, 0x80000000, 0x100000000))) & 0xffffffff)) & (3520490588)) & 0xffffffff))) & 0xffffffff), (-(2113011680))))) & 0xffffffff)), 1111494656), 0, False, 0)
    _v_v16 = (((((_v_v118) ^ (1195883275)) & 0xffffffff)) & 0xffffffffffffffff)
    _v_v125 = (_bor(_v_v16, _ixor(_iadd(_iadd(_imul((-(2)), ((((((_ld_rel(_v_a6, 1 * int(_badd(_uQ(_st, 40888)[0], 14400)), 1)) ^ (77)) & 0xffffffff)) & (72)) & 0xffffffff)), (((_ld_rel(_v_a6, 1 * int(_badd(_uQ(_st, 40888)[0], 14400)), 1)) ^ (77)) & 0xffffffff)), 1592487496), 1592487496))) & 0xffffffff
    _pI(_st, 39256, (_iadd(_isub(_v_v125, _iand(_imul(2, _v_v125), 2740314488)), 1370157244)) & 0xffffffff)
    _st[40712] = (_ixor(_ld_rel(_v_a6, 1 * int(_iadd(_v_v127, 16768)), 1), _v_v62)) & 0xff
    _v_v125 = (_ixor(_iand(((_cast_dyn(_uQ(_st, 39008)[0], 4, 0xffffffff, False, 0x80000000, 0x100000000)) >> ((20) & 63)), 15), 6)) & 0xffffffff
    _v_v127 = (_ixor(_iadd(_isub(_v_v125, _iand(_imul(2, _v_v125), 20)), 122), 122)) & 0xff
    _v_v125 = (_ixor(_iadd(_isub(_ixor(_iand(((_cast_dyn(_uQ(_st, 39032)[0], 4, 0xffffffff, False, 0x80000000, 0x100000000)) >> ((12) & 63)), 240), 64), _imul(2, _iand(_ixor(_iand(((_cast_dyn(_uQ(_st, 39032)[0], 4, 0xffffffff, False, 0x80000000, 0x100000000)) >> ((12) & 63)), 240), 64), 80))), 1282643), 2250311)) & 0xffffffff
    _v_v125 = (_iadd(_isub(_v_v125, _iand(_imul(2, _v_v125), 6425888)), 1874396819)) & 0xffffffff
    _v_v126 = (_ior(_ixor(_iadd(_isub(_v_v127, _iand(_imul(2, _v_v127), 186)), 93), 85), _ixor(_v_v125, 87))) & 0xff
    _v_v127 = (_ixor(_isub(_imul(2, _isub(_v_v126, _iand(_imul(2, _v_v126), 178))), 78), 178)) & 0xff
    _v_v127 = ((((((_isub(_isub(_v_v127, _iand(_imul(2, _v_v127), 120)), 68)) & 0xff)) ^ (202)) & 0xffffffff)) & 0xffffffff
    _v_v127 = (_ixor(_iadd(_isub(_v_v127, ((((((2) * (((_v_v127) & 0xff))) & 0xffffffff)) & (52)) & 0xffffffff)), 251283227), 99403549)) & 0xffffffff
    _v_v62 = (_iadd(_isub(_v_v127, _iand(_imul(2, _v_v127), 338244312)), 1511889260)) & 0xffffffff
    _v_v127 = (_ior(_ixor(((((_v_v125) & 0xffffffff)) >> ((7) & 63)), 4484), _ixor(_isub(_isub(_v_v127, _iand(_imul(2, _v_v127), 13016)), 26260), 6428))) & 0xffff
    _v_v127 = (_ixor(_isub(_imul(8, _isub(_v_v127, _iand(_imul(2, _v_v127), 57428))), 32432), 33104)) & 0xffff
    _v_v127 = ((((((((((((((((((((((((_v_v127) & 0xff)) - (((((((2) * (((_v_v127) & 0xff))) & 0xffffffff)) & (48)) & 0xffffffff))) & 0xffffffff)) + (29)) & 0xffffffff)) & (248)) & 0xffffffff)) ^ (64)) & 0xffffffff)) - ((((((((((2) * ((((((_v_v127) & 0xffff)) - (((((((2) * (((_v_v127) & 0xff))) & 0xffffffff)) & (48)) & 0xffffffff))) & 0xffffffff))) & 0xffffffff)) + (570)) & 0xffffffff)) & (320)) & 0xffffffff))) & 0xffffffff)) + (730044579)) & 0xffffffff)) ^ (58825127)) & 0xffffffff)) & 0xffffffff
    _pQ(_st, 39320, (_ior((((((((((((_v_v127) & 0xffffffff)) - (((((((2) * (((_v_v127) & 0xffffffff))) & 0xffffffff)) & (1342182624)) & 0xffffffff))) & 0xffffffff)) + (1032874608)) & 0xffffffff)) ^ (361917228)) & 0xffffffff), _ixor(((((_v_v62) & 0xffffffff)) >> ((5) & 63)), 42490056))) & 0xffffffffffffffff)
    _v_v45 = _lo_assign(_v_v45, ((_cast_dyn(_v_v45, 4, 0xffffffff, False, 0x80000000, 0x100000000)) >> ((16) & 63)), 0, False, 0)
    _v_v127 = ((((1433445595) - ((((_cast_dyn(_v_v45, 1, 0xff, False, 0x80, 0x100)) & (3)) & 0xffffffff))) & 0xffffffff)) & 0xffffffff
    _v_v125 = (_cast_dyn(_v_v45, 1, 0xff, False, 0x80, 0x100)) & 0xff
    _v_v8 = ((((((((_cast_dyn(_v_v45, 1, 0xff, False, 0x80, 0x100)) & (28)) & 0xffffffff)) ^ (12)) & 0xffffffff)) & 0xffffffff)
    _v_v126 = ((((((((((_v_v8) - (((((((2) * (((_v_v8) & 0xff))) & 0xffffffff)) & (8)) & 0xffffffff))) & 0xffffffff)) + (2368487)) & 0xffffffff)) ^ (272367)) & 0xffffffff)) & 0xffffffff
    _v_v126 = (_ior(_ixor(_v_v127, 1433445595), _ixor(_iadd(_isub(_v_v126, ((((((2) * (((_v_v126) & 0xffff))) & 0xffffffff)) & (2376)) & 0xffffffff)), 121652389), 123748517))) & 0xffffffff
    _v_v127 = (_ixor(_iadd(_iadd(_imul((-(2)), _iand(_ixor(_iand(_isub(_isub(_ixor(_iand(_v_v125, 252), 100), _iand(_imul(2, _ixor(_iand(_v_v125, 252), 100)), 80)), 85), 224), 96), 64)), _ixor(_iand(_isub(_isub(_ixor(_iand(_v_v125, 252), 100), _iand(_imul(2, _ixor(_iand(_v_v125, 252), 100)), 80)), 85), 224), 96)), 222391372), 123824708)) & 0xffffffff
    _pQ(_st, 39360, (((((((((((((((_v_v127) & 0xffffffff)) - (((((((2) * (((_v_v127) & 0xffffffff))) & 0xffffffff)) & (335548032)) & 0xffffffff))) & 0xffffffff)) + (253595472)) & 0xffffffff)) ^ (87919000)) & 0xffffffff)) | ((((((((((((_v_v126) & 0xffffffff)) - (((((((2) * (((_v_v126) & 0xffffffff))) & 0xffffffff)) & (1825627580)) & 0xffffffff))) & 0xffffffff)) + (912813790)) & 0xffffffff)) ^ (912813790)) & 0xffffffff))) & 0xffffffff)) & 0xffffffffffffffff)
    _v_v128 = _coerce_dyn(_ld_st8(7568, 40312), 0xffffffffffffffff, False, 0x0, 0x0)
    _v_v129 = ((_cast_dyn(_v_v128, 4, 0xffffffff, True, 0x80000000, 0x100000000)) & 0xffffffffffffffff)
    _st_st_any(8056, 40800, 4, _badd(_v_v128, 1))
    _pQ(_st, 39240, (((((((_cast_dyn(_v_v80, 4, 0xffffffff, False, 0x80000000, 0x100000000)) - (((((((2) * (_cast_dyn(_v_v80, 4, 0xffffffff, False, 0x80000000, 0x100000000))) & 0xffffffff)) & (1636781978)) & 0xffffffff))) & 0xffffffff)) + (818390989)) & 0xffffffff)) & 0xffffffffffffffff)
    _v_v128 = _lo_assign(_v_v128, (((_uI(_st, 39224)[0]) >> 16) & 0xffff), 0, True, 0)
    _v_v62 = ((((_uI(_st, 39248)[0]) >> 16) & 0xffff)) & 0xffffffff
    _pQ(_st, 40072, (((((((_uQ(_st, 40072)[0]) >> 24) & 0xff)) ^ (120)) & 0xffffffff)) & 0xffffffffffffffff)
    _pQ(_st, 40184, (((((((_uQ(_st, 40184)[0]) >> 24) & 0xff)) ^ (12)) & 0xffffffff)) & 0xffffffffffffffff)
    _v_v80 = _lo_assign(_v_v80, (((_uI(_st, 39272)[0]) >> 16) & 0xffff), 0, False, 0)
    _pQ(_st, 40200, (((((((_uQ(_st, 40200)[0]) >> 24) & 0xff)) ^ (85)) & 0xffffffff)) & 0xffffffffffffffff)
    _pQ(_st, 39264, ((((_cast_dyn(_v_v80, 1, 0xff, False, 0x80, 0x100)) ^ (247)) & 0xffffffff)) & 0xffffffffffffffff)
    _pQ(_st, 40032, (((((((_uQ(_st, 40032)[0]) >> 24) & 0xff)) ^ (9)) & 0xffffffff)) & 0xffffffffffffffff)
    _v_v80 = _lo_assign(_v_v80, (((_uI(_st, 39192)[0]) >> 16) & 0xffff), 0, False, 0)
    _pQ(_st, 40256, (((((((_uQ(_st, 40256)[0]) >> 24) & 0xff)) ^ (60)) & 0xffffffff)) & 0xffffffffffffffff)
    _pQ(_st, 40192, (((((((_uQ(_st, 40192)[0]) >> 24) & 0xff)) ^ (22)) & 0xffffffff)) & 0xffffffffffffffff)
    _pQ(_st, 39224, ((((((_v_v62) & 0xff)) ^ (4)) & 0xffffffff)) & 0xffffffffffffffff)
    _v_v127 = ((((_uI(_st, 39176)[0]) >> 16) & 0xffff)) & 0xffffffff
    _pQ(_st, 39288, (((((((((_uI(_st, 39288)[0]) >> 16) & 0xff)) & 0xff)) ^ (194)) & 0xffffffff)) & 0xffffffffffffffff)
    _v_v62 = ((((_uI(_st, 39304)[0]) >> 16) & 0xffff)) & 0xffffffff
    _pQ(_st, 39312, ((((((_v_v127) & 0xff)) ^ (122)) & 0xffffffff)) & 0xffffffffffffffff)
    _p = _Ptr('st', 6904); _mem_store(_p, 8, _cop_apply(5, _mem_load(_p, 8), 229))
    _pQ(_st, 39208, ((((((_v_v62) & 0xff)) ^ (199)) & 0xffffffff)) & 0xffffffffffffffff)
    _p = _Ptr('st', 7120); _mem_store(_p, 8, _cop_apply(5, _mem_load(_p, 8), 191))
    _p = _Ptr('st', 7088); _mem_store(_p, 8, _cop_apply(5, _mem_load(_p, 8), 10))
    _pQ(_st, 39248, ((((_cast_dyn(_v_v128, 1, 0xff, False, 0x80, 0x100)) ^ (27)) & 0xffffffff)) & 0xffffffffffffffff)
    _pQ(_st, 40080, (((((((_uQ(_st, 40080)[0]) >> 24) & 0xff)) ^ (108)) & 0xffffffff)) & 0xffffffffffffffff)
    _p = _Ptr('st', 6936); _mem_store(_p, 8, _cop_apply(5, _mem_load(_p, 8), 70))
    _p = _Ptr('st', 6912); _mem_store(_p, 8, _cop_apply(5, _mem_load(_p, 8), 250))
    _p = _Ptr('st', 6928); _mem_store(_p, 8, _cop_apply(5, _mem_load(_p, 8), 211))
    _pQ(_st, 39280, ((((_st[39280]) ^ (228)) & 0xffffffff)) & 0xffffffffffffffff)
    _pQ(_st, 40272, (((((((_uQ(_st, 40272)[0]) >> 24) & 0xff)) ^ (117)) & 0xffffffff)) & 0xffffffffffffffff)
    _p = _Ptr('st', 7064); _mem_store(_p, 8, _cop_apply(5, _mem_load(_p, 8), 185))
    _p = _Ptr('st', 6896); _mem_store(_p, 8, _cop_apply(5, _mem_load(_p, 8), 21))
    _pQ(_st, 39272, ((((_cast_dyn(_v_v80, 1, 0xff, False, 0x80, 0x100)) ^ (253)) & 0xffffffff)) & 0xffffffffffffffff)
    _p = _Ptr('st', 7080); _mem_store(_p, 8, _cop_apply(5, _mem_load(_p, 8), 173))
    _p = _Ptr('st', 7056); _mem_store(_p, 8, _cop_apply(5, _mem_load(_p, 8), 144))
    _p = _Ptr('st', 7096); _mem_store(_p, 8, _cop_apply(5, _mem_load(_p, 8), 238))
    _pQ(_st, 40112, (((((((_uQ(_st, 40112)[0]) >> 24) & 0xff)) ^ (3)) & 0xffffffff)) & 0xffffffffffffffff)
    _pQ(_st, 39992, (((((((_uQ(_st, 39992)[0]) >> 24) & 0xff)) ^ (30)) & 0xffffffff)) & 0xffffffffffffffff)
    _v_v125 = ((((_uI(_st, 40136)[0]) >> 16) & 0xffff)) & 0xffffffff
    _v_v128 = _lo_assign(_v_v128, (((_uI(_st, 39000)[0]) >> 16) & 0xffff), 0, True, 0)
    _p = _Ptr('st', 6968); _mem_store(_p, 8, _cop_apply(5, _mem_load(_p, 8), 110))
    _p = _Ptr('st', 7112); _mem_store(_p, 8, _cop_apply(5, _mem_load(_p, 8), 42))
    _pQ(_st, 39232, ((((((_v_v125) & 0xff)) ^ (14)) & 0xffffffff)) & 0xffffffffffffffff)
    _p = _Ptr('st', 7432); _mem_store(_p, 8, _cop_apply(5, _mem_load(_p, 8), 135))
    _p = _Ptr('st', 7384); _mem_store(_p, 8, _cop_apply(5, _mem_load(_p, 8), 58))
    _p = _Ptr('st', 6960); _mem_store(_p, 8, _cop_apply(5, _mem_load(_p, 8), 224))
    _p = _Ptr('st', 7072); _mem_store(_p, 8, _cop_apply(5, _mem_load(_p, 8), 30))
    _pQ(_st, 39984, (((((((_uQ(_st, 39984)[0]) >> 24) & 0xff)) ^ (90)) & 0xffffffff)) & 0xffffffffffffffff)
    _p = _Ptr('st', 7472); _mem_store(_p, 8, _cop_apply(5, _mem_load(_p, 8), 124))
    _pQ(_st, 39296, ((((_cast_dyn(_v_v128, 1, 0xff, False, 0x80, 0x100)) ^ (61)) & 0xffffffff)) & 0xffffffffffffffff)
    _v_v125 = ((((_uI(_st, 38992)[0]) >> 16) & 0xffff)) & 0xffffffff
    _pQ(_st, 40040, (((((((_uQ(_st, 40040)[0]) >> 24) & 0xff)) ^ (88)) & 0xffffffff)) & 0xffffffffffffffff)
    _pQ(_st, 40104, (((((((_uQ(_st, 40104)[0]) >> 24) & 0xff)) ^ (25)) & 0xffffffff)) & 0xffffffffffffffff)
    _p = _Ptr('st', 7168); _mem_store(_p, 8, _cop_apply(5, _mem_load(_p, 8), 66))
    _p = _Ptr('st', 7408); _mem_store(_p, 8, _cop_apply(5, _mem_load(_p, 8), 247))
    _p = _Ptr('st', 7352); _mem_store(_p, 8, _cop_apply(5, _mem_load(_p, 8), 217))
    _pQ(_st, 39304, ((((((_v_v125) & 0xff)) ^ (35)) & 0xffffffff)) & 0xffffffffffffffff)
    _pQ(_st, 39192, (((((((((_uI(_st, 38960)[0]) >> 16) & 0xff)) & 0xff)) ^ (46)) & 0xffffffff)) & 0xffffffffffffffff)
    _pQ(_st, 39904, (((((((_uQ(_st, 39904)[0]) >> 24) & 0xff)) ^ (120)) & 0xffffffff)) & 0xffffffffffffffff)
    _p = _Ptr('st', 7416); _mem_store(_p, 8, _cop_apply(5, _mem_load(_p, 8), 19))
    _v_v128 = _lo_assign(_v_v128, (((_uI(_st, 40392)[0]) >> 16) & 0xffff), 0, True, 0)
    _pQ(_st, 39176, (((((((((_uI(_st, 40232)[0]) >> 16) & 0xff)) & 0xff)) ^ (158)) & 0xffffffff)) & 0xffffffffffffffff)
    _v_v127 = ((((_uI(_st, 38976)[0]) >> 16) & 0xffff)) & 0xffffffff
    _pQ(_st, 39960, (((((((_uQ(_st, 39960)[0]) >> 24) & 0xff)) ^ (4)) & 0xffffffff)) & 0xffffffffffffffff)
    _p = _Ptr('st', 7192); _mem_store(_p, 8, _cop_apply(5, _mem_load(_p, 8), 150))
    _p = _Ptr('st', 7312); _mem_store(_p, 8, _cop_apply(5, _mem_load(_p, 8), 254))
    _p = _Ptr('st', 7048); _mem_store(_p, 8, _cop_apply(5, _mem_load(_p, 8), 99))
    _p = _Ptr('st', 6952); _mem_store(_p, 8, _cop_apply(5, _mem_load(_p, 8), 206))
    _p = _Ptr('st', 7152); _mem_store(_p, 8, _cop_apply(5, _mem_load(_p, 8), 186))
    _pQ(_st, 39160, ((((((_v_v127) & 0xff)) ^ (72)) & 0xffffffff)) & 0xffffffffffffffff)
    _pQ(_st, 39944, (((((((_uQ(_st, 39944)[0]) >> 24) & 0xff)) ^ (18)) & 0xffffffff)) & 0xffffffffffffffff)
    _v_v80 = _lo_assign(_v_v80, (((_uI(_st, 40816)[0]) >> 16) & 0xffff), 0, False, 0)
    _pQ(_st, 39184, ((((_cast_dyn(_v_v128, 1, 0xff, False, 0x80, 0x100)) ^ (17)) & 0xffffffff)) & 0xffffffffffffffff)
    _v_v130 = _coerce_dyn(_uQ(_st, 40120)[0], 0xffffffffffffffff, False, 0x0, 0x0)
    _v_v127 = ((((_uI(_st, 40408)[0]) >> 16) & 0xffff)) & 0xffffffff
    _pQ(_st, 39720, (((((((_uQ(_st, 39720)[0]) >> 24) & 0xff)) ^ (84)) & 0xffffffff)) & 0xffffffffffffffff)
    _p = _Ptr('st', 6944); _mem_store(_p, 8, _cop_apply(5, _mem_load(_p, 8), 50))
    _p = _Ptr('st', 6816); _mem_store(_p, 8, _cop_apply(5, _mem_load(_p, 8), 142))
    _pQ(_st, 39168, ((((((_v_v127) & 0xff)) ^ (73)) & 0xffffffff)) & 0xffffffffffffffff)
    _pQ(_st, 39888, (((((((_uQ(_st, 39888)[0]) >> 24) & 0xff)) ^ (93)) & 0xffffffff)) & 0xffffffffffffffff)
    _p = _Ptr('st', 7320); _mem_store(_p, 8, _cop_apply(5, _mem_load(_p, 8), 169))
    _pQ(_st, 39072, ((((_cast_dyn(_v_v80, 1, 0xff, False, 0x80, 0x100)) ^ (221)) & 0xffffffff)) & 0xffffffffffffffff)
    _p = _Ptr('st', 6864); _mem_store(_p, 8, _cop_apply(5, _mem_load(_p, 8), 123))
    _p = _Ptr('st', 6744); _mem_store(_p, 8, _cop_apply(5, _mem_load(_p, 8), 224))
    _p = _Ptr('st', 6720); _mem_store(_p, 8, _cop_apply(5, _mem_load(_p, 8), 3))
    _pQ(_st, 39056, (((((((_v_v130) >> 16) & 0xff)) ^ (117)) & 0xffffffff)) & 0xffffffffffffffff)
    _pQ(_st, 39040, (((((((_v_v130) >> 8) & 0xff)) ^ (31)) & 0xffffffff)) & 0xffffffffffffffff)
    _p = _Ptr('st', 6840); _mem_store(_p, 8, _cop_apply(5, _mem_load(_p, 8), 81))
    _pQ(_st, 39104, ((((_cast_dyn(_v_v130, 1, 0xff, False, 0x80, 0x100)) ^ (68)) & 0xffffffff)) & 0xffffffffffffffff)
    _p = _Ptr('st', 6920); _mem_store(_p, 8, _cop_apply(5, _mem_load(_p, 8), 202))
    _v_v10 = ((((((((_v_v130) >> 24) & 0xff)) ^ (44)) & 0xffffffff)) & 0xffffffffffffffff)
    _pQ(_st, 40120, (_v_v10) & 0xffffffffffffffff)
    _v_v17 = (((((_cast_dyn(_uQ(_st, 40024)[0], 4, 0xffffffff, False, 0x80000000, 0x100000000)) - (1880260215)) & 0xffffffff)) & 0xffffffffffffffff)
    _st_st_any(6304, 39048, 8, _uQ(_st, 25032)[0])
    _v_v9 = _coerce_dyn(_uQ(_st, 22688)[0], 0xffffffffffffffff, False, 0x0, 0x0)
    _st_st_any(6320, 39064, 8, _v_v9)
    _v_v14 = ((515032756) & 0xffffffffffffffff)
    _pQ(_st, 40024, (_v_v17) & 0xffffffffffffffff)
    V['a6'] = _v_a6
    V['v10'] = _v_v10
    V['v100'] = _v_v100
    V['v101'] = _v_v101
    V['v102'] = _v_v102
    V['v103'] = _v_v103
    V['v104'] = _v_v104
    V['v105'] = _v_v105
    V['v106'] = _v_v106
    V['v107'] = _v_v107
    V['v108'] = _v_v108
    V['v109'] = _v_v109
    V['v11'] = _v_v11
    V['v110'] = _v_v110
    V['v111'] = _v_v111
    V['v112'] = _v_v112
    V['v113'] = _v_v113
    V['v114'] = _v_v114
    V['v115'] = _v_v115
    V['v116'] = _v_v116
    V['v117'] = _v_v117
    V['v118'] = _v_v118
    V['v119'] = _v_v119
    V['v12'] = _v_v12
    V['v120'] = _v_v120
    V['v121'] = _v_v121
    V['v122'] = _v_v122
    V['v123'] = _v_v123
    V['v124'] = _v_v124
    V['v125'] = _v_v125
    V['v126'] = _v_v126
    V['v127'] = _v_v127
    V['v128'] = _v_v128
    V['v129'] = _v_v129
    V['v13'] = _v_v13
    V['v130'] = _v_v130
    V['v14'] = _v_v14
    V['v15'] = _v_v15
    V['v16'] = _v_v16
    V['v17'] = _v_v17
    V['v18'] = _v_v18
    V['v19'] = _v_v19
    V['v20'] = _v_v20
    V['v21'] = _v_v21
    V['v22'] = _v_v22
    V['v23'] = _v_v23
    V['v24'] = _v_v24
    V['v25'] = _v_v25
    V['v26'] = _v_v26
    V['v27'] = _v_v27
    V['v28'] = _v_v28
    V['v29'] = _v_v29
    V['v30'] = _v_v30
    V['v31'] = _v_v31
    V['v32'] = _v_v32
    V['v33'] = _v_v33
    V['v34'] = _v_v34
    V['v35'] = _v_v35
    V['v36'] = _v_v36
    V['v37'] = _v_v37
    V['v38'] = _v_v38
    V['v39'] = _v_v39
    V['v40'] = _v_v40
    V['v41'] = _v_v41
    V['v42'] = _v_v42
    V['v43'] = _v_v43
    V['v44'] = _v_v44
    V['v45'] = _v_v45
    V['v46'] = _v_v46
    V['v47'] = _v_v47
    V['v48'] = _v_v48
    V['v49'] = _v_v49
    V['v50'] = _v_v50
    V['v51'] = _v_v51
    V['v52'] = _v_v52
    V['v53'] = _v_v53
    V['v54'] = _v_v54
    V['v55'] = _v_v55
    V['v56'] = _v_v56
    V['v57'] = _v_v57
    V['v58'] = _v_v58
    V['v59'] = _v_v59
    V['v60'] = _v_v60
    V['v61'] = _v_v61
    V['v62'] = _v_v62
    V['v63'] = _v_v63
    V['v64'] = _v_v64
    V['v65'] = _v_v65
    V['v66'] = _v_v66
    V['v67'] = _v_v67
    V['v68'] = _v_v68
    V['v69'] = _v_v69
    V['v7'] = _v_v7
    V['v70'] = _v_v70
    V['v71'] = _v_v71
    V['v72'] = _v_v72
    V['v73'] = _v_v73
    V['v74'] = _v_v74
    V['v75'] = _v_v75
    V['v76'] = _v_v76
    V['v77'] = _v_v77
    V['v78'] = _v_v78
    V['v79'] = _v_v79
    V['v8'] = _v_v8
    V['v80'] = _v_v80
    V['v81'] = _v_v81
    V['v82'] = _v_v82
    V['v83'] = _v_v83
    V['v84'] = _v_v84
    V['v85'] = _v_v85
    V['v86'] = _v_v86
    V['v87'] = _v_v87
    V['v88'] = _v_v88
    V['v89'] = _v_v89
    V['v9'] = _v_v9
    V['v90'] = _v_v90
    V['v91'] = _v_v91
    V['v92'] = _v_v92
    V['v93'] = _v_v93
    V['v94'] = _v_v94
    V['v95'] = _v_v95
    V['v96'] = _v_v96
    V['v97'] = _v_v97
    V['v98'] = _v_v98
    V['v99'] = _v_v99


RBPS = 0x2018
CTX_LEN = 0x8000
ST_LEN = 0x2100
_ST_BASE = 0x18 - 0x8000
_ST_TOTAL = 0x8000 + ST_LEN
_ARENA_SLOT = RBPS - 256
_CTX_SLOT = RBPS - 64


def run_state(ctx, arena):
    """Return ``(state, v18)`` for one (context, arena) pair."""
    if len(ctx) != CTX_LEN:
        raise ValueError("context must be %d bytes, got %d" % (CTX_LEN, len(ctx)))
    mem = Mem()
    mem.seed_bytes("arena", 0, arena)
    mem.seed_bytes("ctx", 0, ctx)
    mem.zero_space("st", _ST_BASE, _ST_TOTAL)
    V = {name: Ptr("ctx", 0) for name in ("a1", "a2", "a3", "a4", "a5", "a6")}
    mem.ptr_slots[("st", _ARENA_SLOT)] = ("arena", 0)
    mem.ptr_slots[("st", _CTX_SLOT)] = ("ctx", 0)
    _run_band_aot(mem, V)
    v18 = V.get("v18", 0)
    return mem.slice_bytes("st", 0x18, ST_LEN), (v18 if isinstance(v18, int) else 0)
