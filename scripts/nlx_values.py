"""NetLinx token 'variable record' parser (layout from bw GetVariableSize @0xe35e0, GetItem @0xcb044).
Record = u16 type, u16 flags, u16 ?, payload.  flags: 1=inline literal, 3=constant, 4=volatile var (observed)."""
import struct
T = {0x1001:'CHAR',0x1002:'WIDECHAR',0x1003:'INTEGER',0x1004:'SINTEGER',0x1005:'LONG',0x1006:'SLONG',
     0x1007:'FLOAT',0x1008:'DOUBLE',0x1023:'INTEGER',0x1024:'INTEGER',
     0x1011:'CHAR[]',0x1012:'WIDECHAR[]',0x1013:'INTEGER[]',0x1014:'SINTEGER[]',0x1015:'LONG[]',0x1016:'SLONG[]',
     0x1017:'FLOAT[]',0x1018:'DOUBLE[]',0x1020:'DEV',0x1021:'DEVCHAN',0x1022:'DEVLEV',
     0x1028:'DEV[]',0x1029:'DEVCHAN[]',0x102a:'DEVLEV[]',0x102b:'?1023[]',0x102c:'?1024[]',0x1032:'STRUCT',0x1033:'STRUCT[]'}
SCALAR_ELT = {0x1011:0x1001,0x1012:0x1002,0x1013:0x1003,0x1014:0x1004,0x1015:0x1005,0x1016:0x1006,0x1017:0x1007,0x1018:0x1008}
u16 = lambda b,i: struct.unpack_from('>H', b, i)[0]
u32 = lambda b,i: struct.unpack_from('>I', b, i)[0]

def rec_size(b, i):
    t = u16(b, i)
    if t in (0x1001,0x1002,0x1003,0x1004,0x1023,0x1024): return 8
    if t in (0x1005,0x1006,0x1007): return 10
    if t == 0x1008: return 14
    if t == 0x1011:
        n = u32(b, i+8); m = u32(b, i+16)
        return 0x18 + n*m + (m if (n & 1) else 0)
    if t in (0x1012,0x1013,0x1014,0x1015,0x1016,0x1017,0x1018,0x1028,0x1029,0x102a,0x1033,0x102b,0x102c):
        n = u32(b, i+8); m = u32(b, i+16)
        return 0x18 + n*m
    if t == 0x1020: return 0x1e
    if t in (0x1021,0x1022): return 0x2c
    if t == 0x1032:
        return u32(b, i+8) + u16(b, i+12)*4 + 0xe
    raise ValueError(f'rec_size: unknown type {t:#06x} at {i:#x}')

def scalar(b, i):
    t = u16(b, i)
    if t in (0x1001,0x1002,0x1003,0x1023,0x1024): return u16(b, i+6)
    if t == 0x1004: return struct.unpack_from('>h', b, i+6)[0]
    if t == 0x1005: return u32(b, i+6)
    if t == 0x1006: return struct.unpack_from('>i', b, i+6)[0]
    if t == 0x1007: return struct.unpack_from('>f', b, i+6)[0]
    if t == 0x1008: return struct.unpack_from('>d', b, i+6)[0]
    raise ValueError(t)

def nlx_string(data: bytes) -> str:
    """Render bytes as NetLinx string literal: 'abc' or {'abc',$0D,$0A}."""
    if not data: return "''"
    parts = []; cur = ''
    for c in data:
        if 32 <= c < 127:
            cur += "''" if c == 39 else chr(c)
        else:
            if cur: parts.append("'" + cur + "'"); cur = ''
            parts.append(f'${c:02X}')
    if cur: parts.append("'" + cur + "'")
    return parts[0] if len(parts) == 1 else '{' + ','.join(parts) + '}'

def render(b, i, depth=0):
    """Return (text, typename) for a literal / initial-value record."""
    t = u16(b, i)
    if t in (0x1001,0x1002,0x1003,0x1004,0x1005,0x1006,0x1023,0x1024):
        return str(scalar(b, i)), T[t]
    if t in (0x1007,0x1008):
        v = scalar(b, i); return (repr(round(v, 6)) if t == 0x1007 else repr(v)), T[t]
    if t == 0x1020:
        d = u16(b, i+12); p = u16(b, i+20); s = u16(b, i+28)
        return f'{d}:{p}:{s}', 'DEV'
    if t in (0x1021,0x1022):
        dv, _ = render(b, i+6); ch, _ = render(b, i+36)
        return f'{{{dv},{ch}}}', T[t]
    if t in SCALAR_ELT or t in (0x1028,0x1029,0x102a,0x1033,0x102b,0x102c):
        n = u32(b, i+8); ln = u32(b, i+12); m = u32(b, i+16)
        base = i + 0x18
        if t == 0x1011:
            return nlx_string(b[base:base+ln]), f'CHAR[{n}]'
        if t in SCALAR_ELT:
            et = SCALAR_ELT[t]
            vals = []
            for k in range(min(ln, n)):
                off = base + k*m
                if et in (0x1001,0x1002,0x1003): vals.append(str(u16(b,off)) if m==2 else str(b[off]) if m==1 else str(u32(b,off)))
                elif et == 0x1004: vals.append(str(struct.unpack_from('>h',b,off)[0]))
                elif et == 0x1005: vals.append(str(u32(b,off)))
                elif et == 0x1006: vals.append(str(struct.unpack_from('>i',b,off)[0]))
                elif et == 0x1007: vals.append(repr(round(struct.unpack_from('>f',b,off)[0],6)))
                elif et == 0x1008: vals.append(repr(struct.unpack_from('>d',b,off)[0]))
            return '{' + ','.join(vals) + '}', f'{T[et]}[{n}]'
        # arrays of records
        vals = []
        for k in range(min(ln, n)):
            off = base + k*m
            try: vals.append(render(b, off, depth+1)[0])
            except Exception as e: vals.append('?')
        return '{' + ','.join(vals) + '}', f'{T.get(t,hex(t))}[{n}]'
    if t == 0x1032:
        nm = u16(b, i+12); sid = u16(b, i+6)
        # members follow after member offset table (best effort)
        return f'<struct#{sid}>', f'STRUCT#{sid}'
    return f'<rec {t:#06x}>', hex(t)
