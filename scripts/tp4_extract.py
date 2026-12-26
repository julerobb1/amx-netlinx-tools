#!/usr/bin/env python3
"""Minimal AMX FSF (TP4) extractor, ported from fsfreader (GPLv3, A. Theofilu).
Read-only on the input. Gzip members (TP4 XML) are decompressed."""
import sys, os, struct, gzip
HDR, BLK = 12, 526
def pos(b): return HDR if b == 0 else HDR + BLK*b
def main(fn, out):
    d = open(fn,'rb').read()
    assert d[:8] == b'\0FSFILE\0', 'not FSF'
    nxt = struct.unpack_from('<I', d, 8)[0]
    idx = []
    while nxt:
        p = pos(nxt); this, prev, nb, used = struct.unpack_from('<IIIH', d, p)
        if this != nxt: break
        path = d[p+14:p+274].split(b'\0')[0].decode('cp1252')
        tc, tm, fl, sb, sbl, sz = struct.unpack_from('<IIIIII', d, p+274)
        idx.append((path, sb, sbl, sz, tm)); nxt = nb
    os.makedirs(out, exist_ok=True)
    for path, sb, sbl, sz, tm in idx:
        buf = bytearray(); b = sb
        for i in range(sbl):
            p = pos(b); this, prev, nb, used = struct.unpack_from('<IIIH', d, p)
            buf += d[p+14:p+14+used]; b = nb
        data = bytes(buf)
        if data[:2] == b'\x1f\x8b':
            try: data = gzip.decompress(data)
            except Exception as e: print('gz fail', path, e)
        safe = path.replace('\\','/').lstrip('/')
        op = os.path.join(out, safe); os.makedirs(os.path.dirname(op) or out, exist_ok=True)
        open(op,'wb').write(data)
        print(f'{len(data):>9} {path}')
if __name__ == '__main__': main(sys.argv[1], sys.argv[2])
