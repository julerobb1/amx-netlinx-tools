#!/usr/bin/env python3
"""Button -> action map from decoded BUTTON_EVENTs (resolves constant channel/device arrays from initial values)."""
import sys, os, re, collections, struct
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import nlx_decomp as D
from nlx_values import u16, u32, SCALAR_ELT, scalar

def rec_value(rec):
    t = u16(rec, 0)
    if t in (0x1001,0x1002,0x1003,0x1004,0x1005,0x1006,0x1023,0x1024): return scalar(rec, 0)
    if t == 0x1020: return f'{u16(rec,12)}:{u16(rec,20)}:{u16(rec,28)}'
    if t in (0x1021, 0x1022): return (rec_value(rec[6:]), rec_value(rec[36:]))
    if t in SCALAR_ELT and t != 0x1011 or t in (0x1028, 0x1029, 0x102a, 0x1033):
        n, ln, m = u32(rec, 8), u32(rec, 12), u32(rec, 16); out = []
        for k in range(ln):
            o = 0x18 + k*m
            if t in SCALAR_ELT:
                et = SCALAR_ELT[t]
                out.append(rec[o] if m == 1 else u16(rec, o) if m == 2 else u32(rec, o))
            else:
                try: out.append(rec_value(rec[o:o + D.rec_size(rec, o)]))
                except Exception: out.append(None)
        return out
    if t == 0x1011: return bytes(rec[0x18:0x18+u32(rec, 12)]).decode('latin1')
    return None

PARAM_ARGS = {}; MAIN = [None]

def build_param_args(mods, main):
    m114 = main.s.get(0x114, b'')
    if not m114: return
    n, offs = D.table(m114); nodes = {}
    for i in range(1, n+1):
        try: nodes[i] = D.item(m114, offs[i])[0]
        except Exception: pass
    for num, m in mods.items():
        if num == 1: continue
        b113 = m.s.get(0x113, b''); cnt = u32(b113, 0) if b113 else 0
        for k in range(cnt):
            ai = u16(b113, 4+4*k+2)
            if ai in nodes: PARAM_ARGS[(num, k+1)] = nodes[ai]
    MAIN[0] = main

def ev(m, n):
    k = n[0]
    if k == 'lit': return rec_value(n[1])
    if k == 'dcnum': return ev(m, n[1])
    if k == 'ref':
        val = None
        for op in n[1]:
            if op[0] == 'id' and op[1] in (1, 2):
                r = m.vrec(op[1], op[2]); val = rec_value(r) if r is not None else None
            elif op[0] == 'id' and op[1] == 3:
                # 2026-12-06: resolve a module parameter through the caller's DEFINE_MODULE argument
                # (module 0x113 param->arg index, main 0x114 arg expression), evaluated in the main program.
                node = PARAM_ARGS.get((m.num, op[2]))
                if node is None or MAIN[0] is None: return ('PARAM', m.paramnames.get(op[2]))
                val = ev(MAIN[0], node)
                if val is None: return ('PARAM', m.paramnames.get(op[2]))
            elif op[0] == 'index':
                ix = ev(m, op[1])
                if isinstance(val, list) and isinstance(ix, int) and 1 <= ix <= len(val): val = val[ix-1]
                else: return None
            else: return None
        return val
    if k in ('devchan', 'devlev'): return (ev(m, n[1]), ev(m, n[2]))
    return None

def flat(v):
    if isinstance(v, list):
        out = []
        for x in v: out += flat(x)
        return out
    return [v]

def main(tkn, out_md, out_tsv):
    mods, inst, rep, st, mainm = D.decompile(tkn, '/tmp/_bm')
    build_param_args(mods, mainm)
    rows = []
    for num, m in sorted(mods.items()):
        r = D.R(m, D.newstats())
        for e in D.parse_events(m):
            if e['type'] not in (0x5001, 0x5002, 0x5003) or 'items' not in e: continue
            cx = D.Ctx(m)
            for it in e['items']:
                txt = r.devitem(it, cx)
                devs = chans = None
                if it[0] == 'dcnum': it = it[1]
                if it[0] in ('devchan',):
                    devs = flat(ev(m, it[1])); chans = flat(ev(m, it[2]))
                body = D.block_text(r, e['blk'], D.Ctx(m), '')
                acts = [x.strip() for x in body if x.strip() and not x.strip().startswith(('{', '}', '//', 'LOCAL_DEBUG', 'DEBUG(', 'STACK_VAR'))]
                fi, ln = m.block_fileline(e['blk'])
                rows.append({'module': m.name, 'file': os.path.basename(m.files.get(fi, '?').replace('\\', '/')), 'line': ln,
                             'evt': {0x5001: 'PUSH', 0x5002: 'RELEASE', 0x5003: 'HOLD'}[e['type']], 'decl': txt,
                             'devs': ','.join(str(x) for x in (devs or []) if x is not None)[:120],
                             'chans': ','.join(str(x) for x in (chans or []) if x is not None)[:200],
                             'actions': ' | '.join(acts[:6])[:400]})
    with open(out_tsv, 'w') as f:
        f.write('module\tfile\tline\tevent\tdeclaration\tresolved_devices\tresolved_channels\tfirst_actions\n')
        for x in rows: f.write('\t'.join(str(x[k]).replace('\t', ' ') for k in ('module','file','line','evt','decl','devs','chans','actions')) + '\n')
    return rows

if __name__ == '__main__':
    rows = main(sys.argv[1], None, sys.argv[2])
    print(len(rows), 'button handlers')
