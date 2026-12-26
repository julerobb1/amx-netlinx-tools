"""Proper TKN section walker: returns modules -> {section_id: bytes}. Section id = 0x1XX from preamble '05 00 XX 01' just before each packed section."""
import struct, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from unpack_tkn import walk

def load(path):
    data = Path(path).read_bytes()
    names, sections = walk(data)
    mods = []  # list of dict
    cur = None
    for s in sections:
        pre = data[s['hdr']-40:s['hdr']]
        # find last occurrence of 05 00 XX 01 01 05 00 YY 01 -> YY is this section id
        p = pre.rfind(b'\x05\x00')
        # preamble pattern: ... 02 05 00 PREV 01 01 05 00 THIS 01 04 01 00 01 00 04 02 00 IDX 00 09 01 01 02 00 00 00 MOD 00 ...
        q = pre.find(b'\x01\x01\x05\x00')
        sid = None
        if q >= 0:
            sid = 0x100 + pre[q+4]
        mi = pre.find(b'\x09\x01\x01\x02\x00\x00\x00')
        mod = pre[mi+7] if mi >= 0 else None
        s['sid'] = sid; s['mod'] = mod
    bymod = {}
    for s in sections:
        bymod.setdefault((s['mod'], s['owner']), {})[s['sid']] = s['out']
    return names, sections, bymod

if __name__ == '__main__':
    names, sections, bymod = load(sys.argv[1])
    for (m, o), d in bymod.items():
        print(m, o, {hex(k): len(v) for k, v in sorted(d.items(), key=lambda x: x[0] or 0)})
