"""Low-level NetLinx p-code parser -> AST nodes (tuples/dicts).
Grammar recovered from NetLinx master firmware 'bw' (see README)."""
import struct
from nlx_values import rec_size, u16, u32

class PErr(Exception): pass

LITERALS = set(range(0x1001,0x1009)) | {0x1011,0x1012,0x1013,0x1014,0x1015,0x1016,0x1017,0x1018,
            0x1020,0x1021,0x1022,0x1023,0x1024,0x1028,0x1029,0x102a,0x102b,0x102c,0x1032,0x1033}

def item(b, p):
    """Parse one value item. Returns (node, newpos)."""
    t = u16(b, p)
    if t == 0x1047:                       # devchan-as-number prefix
        n, q = item(b, p+2); return ('dcnum', n), q
    if t == 0x1048:
        n, q = ref(b, p+2); return n, q
    if t == 0x1049:
        return numexpr(b, p+2)
    if t == 0x104a:
        return strexpr(b, p+2)
    if t == 0x1040:
        d, q = item(b, p+2); pp, q = item(b, q); s, q = item(b, q)
        return ('devexpr', d, pp, s), q
    if t in (0x1041, 0x1042):
        d, q = item(b, p+2); c, q = item(b, q)
        return ('devchan' if t == 0x1041 else 'devlev', d, c), q
    if t in LITERALS:
        sz = rec_size(b, p)
        return ('lit', bytes(b[p:p+sz])), p + sz
    raise PErr(f'item: bad token {t:#06x} at {p:#x}')

OPS = {0x2001:'+',0x2002:'-',0x2003:'*',0x2004:'/',0x2005:'%',0x2006:'<',0x2007:'>',0x2008:'==',
       0x2009:'<=',0x200a:'>=',0x200b:'<>',0x200c:'&&',0x200d:'||',0x200e:'^^',0x200f:'!',
       0x2010:'&',0x2011:'|',0x2012:'^',0x2013:'~',0x2014:'<<',0x2015:'>>'}
UNARY = {0x200f, 0x2013}

def numexpr(b, p):
    st = []
    while True:
        t = u16(b, p)
        if t == 0x2000:
            p += 2
            if len(st) != 1: return ('rpn', st), p
            return st[0], p
        if t in OPS:
            p += 2
            if t in UNARY:
                if not st: raise PErr(f'numexpr underflow at {p:#x}')
                st.append(('un', OPS[t], st.pop()))
            else:
                if len(st) < 2: raise PErr(f'numexpr underflow at {p:#x}')
                r = st.pop(); l = st.pop(); st.append(('bin', OPS[t], l, r))
            continue
        n, p = item(b, p); st.append(n)

def strexpr(b, p):
    parts = []
    while True:
        t = u16(b, p)
        if t == 0x1000: return ('strexpr', parts), p+2
        n, p = item(b, p); parts.append(n)

def ref(b, p):
    """REF chain until 0x3000. Returns ('ref', [ops]) ."""
    ops = []
    while True:
        t = u16(b, p)
        if t == 0x3000: return ('ref', ops), p+2
        if t == 0x3001:
            ops.append(('id', u16(b, p+2), u16(b, p+4))); p += 6
        elif t == 0x3005:
            ops.append(('slot', u16(b, p+2))); p += 4
        elif t == 0x3006:
            ops.append(('retslot',)); p += 2
        elif t == 0x300c:
            n, p = item(b, p+2); ops.append(('index', n))
        elif t in (0x3010, 0x3011, 0x3012):
            ops.append(({0x3010:'frame',0x3011:'addlocals',0x3012:'reduce'}[t], u16(b, p+2))); p += 4
        elif t == 0x3013:
            q = p+2
            slot, typ, size, nd = u16(b,q), u16(b,q+2), u16(b,q+4), u16(b,q+6)
            dims = [u32(b, q+8+4*k) for k in range(min(nd,5))]
            end = q+8+4*nd if nd < 5 else q+4*nd+28
            ops.append(('decl', slot, typ, size, dims)); p = end
        elif t == 0x3014:
            slot = u16(b, p+2)
            if u16(b, p+4) != 0x1048: raise PErr(f'3014 without 1048 at {p:#x}')
            n, p = ref(b, p+6); ops.append(('argref', slot, n))
        elif t == 0x3015:
            typ, slot = u16(b, p+2), u16(b, p+4)
            n, p = item(b, p+6); ops.append(('argval', slot, typ, n))
        elif t == 0x3016:
            ops.append(('restore',)); p += 2
        elif t == 0x3017:
            slot = u16(b, p+2); n, p = item(b, p+4); ops.append(('argexp', slot, n))
        elif t == 0x3018:
            ops.append(('call', u16(b, p+2))); p += 4
        elif t == 0x301a:
            ops.append(('lib', u16(b, p+2))); p += 4
        else:
            raise PErr(f'ref: bad token {t:#06x} at {p:#x}')

def items_until(b, p, end):
    out = []
    while p < end:
        n, p = item(b, p); out.append(n)
    if p != end: raise PErr(f'items overrun {p:#x}>{end:#x}')
    return out

# ---------------- statements ----------------
CHANOPS = {0x4010:'TO',0x4011:'MIN_TO',0x4012:'ON',0x4013:'OFF',0x4014:'TOTAL_OFF',0x4015:'PULSE'}
SENDOPS = {0x4016:'SEND_STRING',0x4017:'SEND_COMMAND',0x4018:'SEND_LEVEL'}
WAITCTL = {0x4022:'PAUSE_WAIT',0x4023:'RESTART_WAIT',0x4024:'CANCEL_WAIT',
           0x4025:'PAUSE_WAIT_UNTIL',0x4026:'RESTART_WAIT_UNTIL',0x4027:'CANCEL_WAIT_UNTIL'}
DEVCTL = {0x4030:'CREATE_BUFFER',0x4031:'CREATE_MULTI_BUFFER',0x4032:'CREATE_LEVEL',0x4033:'CLEAR_BUFFER',
          0x4042:'COMBINE_CHANNELS',0x4043:'UNCOMBINE_CHANNELS',0x4044:'COMBINE_LEVELS',0x4045:'UNCOMBINE_LEVELS',
          0x4046:'COMBINE_DEVICES',0x4047:'UNCOMBINE_DEVICES',0x4048:'TRANSLATE_DEVICE',0x4049:'UNTRANSLATE_DEVICE'}

def stmt(b, p):
    """Parse one statement at p. Returns dict with op, pos, end(of record), fields."""
    t = u16(b, p)
    if t & 0xf000 != 0x4000: raise PErr(f'stmt: bad token {t:#06x} at {p:#x}')
    f = p + 2
    L = u32(b, f); end = f + L
    s = {'op': t, 'pos': p, 'end': end}
    if t in (0x4000, 0x4001):
        s['end'] = f + 4  # length field not honoured by runtime for END/RETURN
    elif t == 0x4002:
        s['target'] = (f + L) & 0xffffffff if L < 0x80000000 else f + L - 0x100000000
        s['end'] = f + 4
    elif t in (0x4003, 0x4004, 0x4005):
        B = u32(b, f+4)
        s['cond'], q = item(b, f+8)
        s['body'] = (f + 4 + B, end); s['condend'] = q
    elif t in (0x4006, 0x4007):
        B = u32(b, f+4)
        s['list'] = items_until(b, f+8, f+4+B) if f+4+B > f+8 else []
        s['body'] = (f+4+B, end)
    elif t == 0x4009:
        s['expr'], q = ref(b, f+4)
        if q != end: raise PErr(f'4009 length mismatch at {p:#x}')
    elif t in CHANOPS:
        s['args'] = items_until(b, f+4, end)
    elif t in SENDOPS:
        s['args'] = items_until(b, f+4, end)
    elif t in (0x4020, 0x4021):
        B = u32(b, f+4); s['waitid'] = u16(b, f+8)
        s['time'], q = item(b, f+10)
        if t == 0x4021:
            s['cond'], q = item(b, q)
        s['body'] = (f+4+B, end); s['condend'] = q
    elif t in WAITCTL:
        s['waitid'] = u16(b, f+4)
    elif t == 0x4050:
        s['atype'] = u16(b, f+4)
        s['args'] = items_until(b, f+6, end)
    else:
        s['raw'] = (f+4, end)
    return s
