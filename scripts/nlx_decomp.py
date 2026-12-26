#!/usr/bin/env python3
"""NetLinx .tkn decompiler (static; opcode semantics recovered from AMX master firmware 'bw').
Usage: nlx_decomp.py <file.tkn> <outdir>
Every code block is parsed with exact length accounting; anything not understood is emitted as a
commented raw hex listing rather than guessed."""
import sys, os, struct, re, collections, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import tkn_sections
from tkn_records import records, cstr
from tkn_vars import table
from nlx_values import rec_size, render as render_lit, u16, u32, T as TNAME, SCALAR_ELT, nlx_string
from nlx_parse import stmt, item, ref, PErr, CHANOPS, SENDOPS, WAITCTL, DEVCTL

SECRET_RE = re.compile(r'PASS(WORD|WD)?|PWD|HASH|SECRET|LOGIN_?PW', re.I)

LIB = {0xf001:'ATOI',0xf002:'ATOL',0xf003:'ATOF',0xf004:'DATE_TO_DAY',0xf005:'DATE_TO_MONTH',0xf006:'DATE_TO_YEAR',
 0xf007:'DAY_OF_WEEK',0xf008:'FILE_CLOSE',0xf009:'FILE_COPY',0xf00a:'FILE_CREATEDIR',0xf00b:'FILE_DELETE',0xf00c:'FILE_DIR',
 0xf00d:'FILE_GETDIR',0xf00e:'FILE_OPEN',0xf00f:'FILE_READ',0xf010:'FILE_READ_LINE',0xf011:'FILE_REMOVEDIR',0xf012:'FILE_RENAME',
 0xf013:'FILE_SEEK',0xf014:'FILE_SETDIR',0xf015:'FILE_WRITE',0xf016:'FILE_WRITE_LINE',0xf017:'FIND_STRING',0xf018:'FTOA',
 0xf019:'HEXTOI',0xf01a:'IP_CLIENT_CLOSE',0xf01b:'IP_CLIENT_OPEN',0xf01c:'IP_SERVER_CLOSE',0xf01d:'IP_SERVER_OPEN',0xf01e:'ITOA',
 0xf01f:'ITOHEX',0xf020:'LEFT_STRING',0xf021:'LENGTH_ARRAY',0xf022:'LENGTH_STRING',0xf023:'LOAD_DUET_MODULE?',0xf032:'LENGTH_ARRAY/*?f032*/',0xf074:'REBUILD_EVENT',0xf024:'LOWER_STRING',
 0xf025:'MAX_LENGTH_ARRAY',0xf026:'MAX_LENGTH_STRING',0xf027:'MID_STRING',0xf028:'RANDOM_NUMBER',0xf029:'REMOVE_STRING',
 0xf02a:'RIGHT_STRING',0xf02b:'SET_LENGTH_ARRAY',0xf02c:'SET_LENGTH_STRING',0xf02d:'TIME_TO_HOUR',0xf02e:'TIME_TO_MINUTE',
 0xf02f:'TIME_TO_SECOND',0xf031:'UPPER_STRING',0xf033:'COMPARE_STRING',0xf034:'IP_MC_SERVER_OPEN',0xf035:'FORMAT',
 0xf036:'TIMELINE_CREATE',0xf037:'TIMELINE_KILL',0xf038:'TIMELINE_RELOAD',0xf039:'TIMELINE_PAUSE',0xf03a:'TIMELINE_RESTART',
 0xf03b:'TIMELINE_SET',0xf03c:'TIMELINE_GET',0xf03d:'TIMELINE_ACTIVE',0xf03e:'TIMELINE_DYNAMIC_ID',0xf040:'GET_BUFFER_CHAR',
 0xf041:'GET_MULTI_BUFFER_STRING',0xf042:'GET_BUFFER_STRING',0xf043:'DEVICE_ID',0xf044:'DEVICE_ID_STRING',0xf045:'DEVICE_INFO',
 0xf046:'DO_PUSH',0xf047:'DO_RELEASE',0xf048:'REDIRECT_STRING',0xf049:'SET_PULSE_TIME',0xf04a:'SET_TIMER',
 0xf04b:'VARIABLE_TO_STRING',0xf04c:'STRING_TO_VARIABLE',0xf051:'GET_SERIAL_NUMBER',0xf053:'SET_SYSTEM_NUMBER',
 0xf056:'GET_DNS_LIST',0xf057:'SET_DNS_LIST',0xf058:'GET_IP_ADDRESS',0xf059:'SET_IP_ADDRESS',0xf05b:'GET_URL_LIST',
 0xf05c:'ADD_URL_LIST',0xf05d:'DELETE_URL_LIST',0xf05f:'REBOOT',0xf060:'DO_PUSH_TIMED',0xf061:'SET_OUTDOOR_TEMPERATURE',
 0xf062:'SET_VIRTUAL_LEVEL_COUNT',0xf063:'SET_VIRTUAL_CHANNEL_COUNT',0xf064:'SET_VIRTUAL_PORT_COUNT',0xf065:'TYPE_CAST',
 0xf066:'RAW_BE',0xf067:'RAW_LE',0xf068:'ASTRO_CLOCK',0xf069:'ABS_VALUE',0xf06a:'MAX_VALUE',0xf06b:'MIN_VALUE',
 0xf06c:'VARIABLE_TO_XML',0xf06d:'XML_TO_VARIABLE',0xf06e:'LENGTH_VARIABLE_TO_XML',0xf070:'GET_QUEUE?',0xf071:'SET_QUEUE?',
 0xf072:'GET_THRESHOLD?',0xf073:'SET_THRESHOLD?',0xf075:'DO_CUSTOM?',0xf076:'DUET_MEM_SIZE_SET',
 0xf08c:'DEVICE_STANDBY',0xf08d:'DEVICE_WAKE',0xf08e:'IP_SET_OPTION',0xf08f:'IP_CLIENT_OPEN',0xf0b0:'SET_LOG_LEVEL',
 0xf0b2:'AMX_LOG',0xf0b6:'EXP_VALUE',0xf0b7:'LOG_VALUE',0xf0b8:'LOG10_VALUE',0xf0b9:'POWER_VALUE',0xf0ba:'SQRT_VALUE',
 0xf0c9:'SSH_CLIENT_OPEN?',0xf0ca:'SSH_CLIENT_CLOSE?',0xf0ce:'TLS_CLIENT_OPEN?',0xf0cf:'TLS_CLIENT_CLOSE?'}
for _i, _n in enumerate(range(0xf079, 0xf08b)): LIB.setdefault(_n, f'CLKMGR_FN_{_n:04X}?')
SYS = {}
EVT = {0x5001:('BUTTON_EVENT','PUSH'),0x5002:('BUTTON_EVENT','RELEASE'),0x5003:('BUTTON_EVENT','HOLD'),
       0x5004:('CHANNEL_EVENT','ON'),0x5005:('CHANNEL_EVENT','OFF'),0x5006:('DATA_EVENT','COMMAND'),
       0x5007:('DATA_EVENT','STRING'),0x5009:('DATA_EVENT','ONLINE'),0x500a:('DATA_EVENT','OFFLINE'),
       0x500b:('DATA_EVENT','ONERROR'),0x5011:('DATA_EVENT','STANDBY'),0x5012:('DATA_EVENT','AWAKE'),
       0x500c:('LEVEL_EVENT',None),0x500d:('TIMELINE_EVENT',None),0x500f:('CUSTOM_EVENT',None)}
PREC = {'||':2,'^^':2,'&&':2,'|':3,'&':3,'^':3,'<':4,'>':4,'==':4,'<=':4,'>=':4,'<>':4,'+':5,'-':5,'<<':6,'>>':6,'*':7,'/':7,'%':7}  # NetLinx operator precedence
DECLT = {0x1001:'CHAR',0x1002:'WIDECHAR',0x1003:'INTEGER',0x1004:'SINTEGER',0x1005:'LONG',0x1006:'SLONG',0x1007:'FLOAT',
         0x1008:'DOUBLE',0x1020:'DEV',0x1021:'DEVCHAN',0x1022:'DEVLEV',0x1011:'CHAR',0x1012:'WIDECHAR',0x1013:'INTEGER',
         0x1014:'SINTEGER',0x1015:'LONG',0x1016:'SLONG',0x1017:'FLOAT',0x1018:'DOUBLE',0x1028:'DEV',0x1029:'DEVCHAN',0x102a:'DEVLEV'}
ARGT = {1:'number',3:'DEV',4:'string',5:'DEV/DEVCHAN set',6:'struct',7:'array'}

class Module:
    def __init__(self, num, name, secs, main=None):
        self.num, self.name, self.s, self.main = num, name, secs, main
        self.files = {}; self.funcs = {}; self.g = {1:{}, 2:{}, 4:{}}; self.symfile = {1:{}, 2:{}, 4:{}}
        self.symorder = {1:{}, 2:{}, 4:{}}
        self.locals = collections.defaultdict(dict); self.params = collections.defaultdict(dict)
        self.structs = {}; self.paramnames = {}
        self.lines = {}
        for t, p in records(secs.get(0x131, b'')): self.files[u16(p, 0)] = cstr(p[2:])
        for t, p in records(secs.get(0x133, b'')):
            blk = u16(p, 0); fi = u16(p, 6); ln = u32(p, 8); nm = cstr(p[12:])
            self.funcs[blk] = (nm, fi, ln)
        for t, p in records(secs.get(0x134, b'')):
            a, k, i, f = struct.unpack_from('>4H', p, 0); sid, e = struct.unpack_from('>II', p, 8); nm = cstr(p[16:])
            if k == 4 and i < 0xf000: self.paramnames[i] = nm.lstrip('^'); self.symfile.setdefault(3, {})[i] = f; continue
            self.g[k][i] = nm; self.symfile[k][i] = f; self.symorder[k][i] = sid
        for t, p in records(secs.get(0x135, b'')):
            isp, slot, fi = u16(p, 0), u16(p, 2), u16(p, 4); nm = cstr(p[14:])
            fn, _, v = nm.partition('^')
            (self.params if isp else self.locals)[fn][slot] = v
        for t, p in records(secs.get(0x132, b'')):
            sidx, nmem = u16(p, 0), u16(p, 2); nm = cstr(p[4:]); mem = {}
            j = 4 + len(nm.encode('latin1')) + 1
            while j < len(p) - 6:
                if p[j] == 0x53 and p[j+1] == 0x0f:
                    L = u32(p, j+2)
                    if L < 4: break
                    q = p[j+6:j+2+L]; mem[u16(q, 0)] = cstr(q[2:]); j = j + 2 + L
                else: j += 1
            self.structs[sidx] = [nm, mem]
        # debug line info 0x136: [u32 codeoff][u16 file][u32 line]...
        self.lineinfo = []; self.scopes_at = {}
        for t, p in records(secs.get(0x136, b'')):
            off = u32(p, 0); self.lineinfo.append((off, u16(p, 4), u32(p, 6)))
            n = u32(p, 10); self.scopes_at[off] = [u32(p, 14 + 4*k) for k in range(n) if 14 + 4*k + 4 <= len(p)]
        self.lineinfo.sort()
        self.code = secs.get(0x122, b'')
        self.ncode, self.coffs = table(self.code) if self.code else (0, [None])
        self.cends = self.coffs[2:] + [len(self.code)]
        self.vtab = {k: (secs[s], table(secs[s])[1]) for k, s in ((1, 0x111), (2, 0x112)) if s in secs}
        self.instances = {}
        self.tlnames = collections.defaultdict(list)
        if 1 in self.vtab:
            for i, n in self.g[1].items():
                if re.search(r'_TL(\d*)$', n):
                    rec = self.vrec(1, i)
                    if rec is not None and u16(rec, 2) == 3 and u16(rec, 0) in (0x1001, 0x1003, 0x1005, 0x1006):
                        from nlx_values import scalar
                        self.tlnames[scalar(rec, 0)].append(n.lstrip('^'))
        self.struct_sample = {}
        def walk(rec):
            t = u16(rec, 0)
            if t == 0x1032:
                self.struct_sample.setdefault(u16(rec, 6), rec)
                for j in range(1, u16(rec, 12) + 1):
                    mr = struct_member_type(rec, j)
                    if mr is not None: walk(mr)
            elif t == 0x1033 and len(rec) > 0x18:
                try: walk(rec[0x18:0x18 + rec_size(rec, 0x18)])
                except Exception: pass
        for k in self.vtab:
            v, offs = self.vtab[k]
            for j in range(1, len(offs)):
                if u16(v, offs[j]) in (0x1032, 0x1033): walk(v[offs[j]:offs[j]+rec_size(v, offs[j])])
        # event/start-scope stack variables (0x135 entries with empty function name): (file, line, slot, name)
        self.scopevars = []
        for t, p in records(secs.get(0x135, b'')):
            nm = cstr(p[14:])
            if nm.startswith('^'): self.scopevars.append((u32(p, 10), u16(p, 2), nm[1:]))

    # ---- names ----
    def gname(self, k, i):
        if k in (1, 2):
            n = self.g[k].get(i)
            if n is None: return f'G{k}_{i}'
            n = n.split('^', 1)[1] if '^' in n else n
            if n.startswith('<DUPSYMBOL>'): return 'DUPSYMBOL_' + n[11:]
            if n.startswith('<CONST>'): return None   # anonymous literal constant -> render value
            return n
        if k == 3: return self.paramnames.get(i, f'PARAM_{i}')
        if k == 4:
            n = self.g[4].get(i); return n.lstrip('^') if n else f'SYSVAR_{i:04X}'
        return f'?{k}_{i}'
    def vrec(self, k, i):
        if k not in self.vtab: return None
        v, offs = self.vtab[k]
        if i >= len(offs): return None
        return v[offs[i]:offs[i]+rec_size(v, offs[i])]
    def fname(self, blk): return self.funcs.get(blk, (f'FUNC_BLOCK_{blk}', 0, 0))[0]
    def line_of(self, off):
        import bisect
        j = bisect.bisect_right(self.lineinfo, (off, 0xffff, 0xffffffff)) - 1
        if j >= 0 and self.lineinfo[j][0] == off: return self.lineinfo[j][1:]
        return None
    def block_fileline(self, blk):
        if blk in self.funcs: return self.funcs[blk][1], self.funcs[blk][2]
        import bisect
        o = self.coffs[blk]; e = self.cends[blk-1]
        j = bisect.bisect_left(self.lineinfo, (o, 0, 0))
        if j < len(self.lineinfo) and self.lineinfo[j][0] < e: return self.lineinfo[j][1], self.lineinfo[j][2]
        return 0, 0

BUILTIN_STRUCTS = {'TBUTTON','TCHANNEL','TDATA','TLEVEL','TTIMELINE','TCUSTOM','URL_STRUCT','DNS_STRUCT',
    'IP_ADDRESS_STRUCT','DEV_INFO_STRUCT','CLKMGR_TIMEOFFSET_STRUCT','CLKMGR_TIMESERVER_STRUCT','DATA_FEED','DATA_FIELD',
    'DATA_RECORD','WC_DATA_FEED','WC_DATA_FIELD','WC_DATA_RECORD','LAST_LOGIN_INFO','LOGIN_INFO_STRUCT'}

def rec_typedecl(m, rec, name):
    """NetLinx declaration text for a value record's type."""
    t = u16(rec, 0); dims = []
    while t == 0x1033:
        dims.append(u32(rec, 8)); rec = rec[0x18:]; t = u16(rec, 0)
    if t in SCALAR_ELT or t in (0x1028, 0x1029, 0x102a):
        return f'{DECLT[t]} {name}' + ''.join(f'[{d}]' for d in dims) + f'[{u32(rec, 8)}]'
    if t == 0x1032:
        st = m.structs.get(u16(rec, 6)); tn = st[0] if st else f'STRUCT_{u16(rec, 6)}'
    else: tn = DECLT.get(t, TNAME.get(t, '?'))
    return f'{tn} {name}' + ''.join(f'[{d}]' for d in dims)

def struct_member_type(rec, idx):
    """rec = bytes of a 1032 record; return member record bytes for 1-based idx."""
    nm = u16(rec, 12)
    if not (1 <= idx <= nm): return None
    o = 14 + 4*(idx-1) + u32(rec, 14 + 4*(idx-1))   # offsets are relative to their own slot
    try: return rec[o:o+rec_size(rec, o)]
    except Exception: return None

def elem_type(rec):
    t = u16(rec, 0)
    if t in (0x1033, 0x1028, 0x1029, 0x102a) or t in SCALAR_ELT:
        if t in SCALAR_ELT: return None
        if u32(rec, 12) > 0 or len(rec) > 0x18:
            try: return rec[0x18:0x18+rec_size(rec, 0x18)]
            except Exception: return None
    return None

BUILTIN_MEMBERS = {'DEV': {1: ('NUMBER', None), 2: ('PORT', None), 3: ('SYSTEM', None)},
                   'DEVCHAN': {1: ('DEVICE', 'DEV'), 2: ('CHANNEL', None)},
                   'DEVLEV': {1: ('DEVICE', 'DEV'), 2: ('LEVEL', None)}}
SYSSTRUCT_MTYPES = {1: {1: 'DEVCHAN', 3: 'DEV'}, 2: {1: 'DEV', 3: 'DEV'}, 3: {1: 'DEV', 6: 'DEV'},
                    4: {1: 'DEVLEV', 3: 'DEV'}, 6: {1: 'DEV', 10: 'DEV'}}
SYSVAR_TYPE = {0xf010: 1, 0xf015: 2, 0xf012: 3, 0xf013: 4, 0xf014: 5, 0xf016: 6,
               0xf001: 'DEV', 0xf004: 'DEV', 0xf003: 'DEVCHAN', 0xf006: 'DEVCHAN'}
REC_BUILTIN = {0x1020: 'DEV', 0x1021: 'DEVCHAN', 0x1022: 'DEVLEV'}

class Ctx:
    def __init__(self, mod, func=None):
        self.m = mod; self.func = func; self.decls = {}; self.slottypes = {}; self.scope = None; self.fends = set()
        self.uncertain = set(); self.calls = collections.Counter(); self.rettype = None; self.retdecl = None

class R:
    """renderer"""
    def __init__(self, mod, stats):
        self.m = mod; self.st = stats

    # ---------- expressions ----------
    def lit(self, b):
        try:
            txt, ty = render_lit(b, 0)
        except Exception as e:
            return f'/*?lit {b[:16].hex()}*/'
        return txt

    def expr(self, n, cx, prec=0):
        k = n[0]
        if k == 'lit': return self.lit(n[1])
        if k == 'dcnum': return self.expr(n[1], cx, prec)
        if k == 'ref': return self.ref(n, cx)[0]
        if k == 'devexpr': return f'{self.expr(n[1],cx)}:{self.expr(n[2],cx)}:{self.expr(n[3],cx)}'
        if k in ('devchan', 'devlev'): return '{' + self.expr(n[1], cx) + ',' + self.expr(n[2], cx) + '}'
        if k == 'strexpr':
            parts = [self.expr(x, cx) for x in n[1]]
            return parts[0] if len(parts) == 1 else '"' + ','.join(parts) + '"'
        if k == 'un':
            return f'{n[1]}{self.expr(n[2], cx, 9)}' if n[1] != '!' else f'!{self.expr(n[2], cx, 9)}'
        if k == 'bin':
            p = PREC[n[1]]
            s = f'{self.expr(n[2], cx, p)} {n[1]} {self.expr(n[3], cx, p+1)}'
            return f'({s})' if p < prec or (prec and p <= 4) else s
        if k == 'rpn':
            return '/*RPN?*/(' + ' '.join(self.expr(x, cx) if isinstance(x, tuple) else str(x) for x in n[1]) + ')'
        return f'/*?{k}*/'

    def devitem(self, n, cx):
        """render item in channel-list context: ON[dev,ch] without braces"""
        if n[0] == 'dcnum': n = n[1]
        if n[0] in ('devchan', 'devlev'): return self.expr(n[1], cx) + ',' + self.expr(n[2], cx)
        if n[0] == 'lit' and u16(n[1], 0) in (0x1021, 0x1022):
            t = self.lit(n[1]); return t[1:-1] if t.startswith('{') else t
        return self.expr(n, cx)

    def ref(self, n, cx):
        m = self.m; cur = None; ctype = None; frames = []; side = []
        for op in n[1]:
            o = op[0]
            if o == 'id':
                k, i = op[1], op[2]
                if k == 0:
                    mn, ctype = self.member(ctype, i)
                    if mn is None and ctype is None:
                        base = re.sub(r'\[.*?\]', '', cur or '').split('.')[-1].upper()
                        guess = 'DEVCHAN' if base.startswith('DC') else 'DEVLEV' if base.startswith('DL') else 'DEV' if base.startswith('DV') else None
                        if guess and i in BUILTIN_MEMBERS[guess]:
                            mn, ctype = BUILTIN_MEMBERS[guess][i]; cx.uncertain.add(f'member names on untyped params guessed from dv/dc naming convention')
                    if mn is None:
                        mn = f'MEMBER_{i}'; cx.uncertain.add('some struct member names unresolved (MEMBER_n)')
                    cur = f'{cur}.{mn}'
                else:
                    nm = m.gname(k, i)
                    if nm is None:
                        r = m.vrec(k, i); cur = self.lit(r) if r else f'CONST_{i}'; ctype = None
                    else:
                        cur = nm; ctype = m.vrec(k, i) if k in (1, 2) else (SYSVAR_TYPE.get(i) if k == 4 else None)
            elif o == 'slot':
                s = op[1]; cur = self.slotname(s, cx); d = cx.decls.get(s)
                ctype = (d[2] if d[1] == 0x1032 else REC_BUILTIN.get(d[1])) if d else cx.slottypes.get(('param', s))
            elif o == 'retslot':
                cur = '__RETURN__'
            elif o == 'index':
                cur = f'{cur}[{self.expr(op[1], cx)}]'
                if isinstance(ctype, (bytes, bytearray)): ctype = elem_type(ctype)
            elif o == 'frame':
                frames.append({})
            elif o in ('addlocals', 'reduce', 'restore'):
                pass
            elif o == 'decl':
                _, slot, typ, size, dims = op
                if frames: continue          # temp declared in a callee frame (argument staging)
                if slot == 1: cx.retdecl = (slot, typ, size, dims); continue
                cx.decls[slot] = (slot, typ, size, dims)
                side.append(('decl', slot))
            elif o in ('argref', 'argval', 'argexp'):
                slot = op[1]
                v = self.ref(op[2], cx)[0] if o == 'argref' else self.expr(op[3] if o == 'argval' else op[2], cx)
                if o == 'argval': cx.slottypes.setdefault(('arg', slot), op[2])
                if frames: frames[-1][slot] = (v, op[2] if o == 'argval' else (('ref', v) if o == 'argref' else -1))
                else:
                    side.append(('assign', f'{self.slotname(slot, cx)} = {v}'))
            elif o in ('call', 'lib'):
                args = frames.pop() if frames else {}
                if o == 'call':
                    nm = m.fname(op[1]); self.st['calls'][nm] += 1
                    self.st['argtypes'].setdefault(nm, {})
                    for s, (v, t) in args.items(): self.st['argtypes'][nm].setdefault(s, []).append(t)
                    # 2026-12-06: record params forwarded unchanged into another user function (evidence for typing)
                    if cx.func:
                        mine = set(m.params.get(cx.func, {}).values())
                        for s, (v, t) in args.items():
                            if isinstance(t, tuple) and t[0] == 'ref' and t[1] in mine:
                                self.st['argtypes'].setdefault('__fwd__', {}).setdefault((cx.func, t[1]), set()).add((nm, s))
                else:
                    nm = LIB.get(op[1], f'LIB_{op[1]:04X}?')
                    if op[1] not in LIB: cx.uncertain.add(f'library id {op[1]:#06x} unknown')
                if o == 'call':
                    pn = m.params.get(nm, {})
                    for s_ in list(args):
                        if re.search(r'PASS|PWD|USER|LOGIN|SECRET|KEY', pn.get(s_, ''), re.I) and args[s_][0].startswith("'"):
                            args[s_] = ("'<redacted>'", args[s_][1])
                cur = f'{nm}(' + ', '.join(args[s][0] for s in sorted(args)) + ')'; ctype = None
        return (cur if cur is not None else ''), side

    def member(self, ctype, i):
        m = self.m
        if isinstance(ctype, (bytes, bytearray)):
            t = u16(ctype, 0)
            if t in REC_BUILTIN: ctype = REC_BUILTIN[t]
            elif t == 0x1032:
                sid = u16(ctype, 6); st = m.structs.get(sid)
                mem = struct_member_type(ctype, i)
                return (st[1].get(i) if st else None), mem
            else: return None, None
        if isinstance(ctype, str):
            e = BUILTIN_MEMBERS.get(ctype, {}).get(i)
            return (e[0], e[1]) if e else (None, None)
        if isinstance(ctype, int):
            st = m.structs.get(ctype)
            nm = st[1].get(i) if st else None
            if ctype in SYSSTRUCT_MTYPES: return nm, SYSSTRUCT_MTYPES[ctype].get(i)
            sample = m.struct_sample.get(ctype)
            return nm, (struct_member_type(sample, i) if sample is not None else None)
        return None, None

    def slotname(self, s, cx):
        fn = cx.func
        if fn:
            if s == 1: return '__RETURN__'
            n = self.m.params.get(fn, {}).get(s) or self.m.locals.get(fn, {}).get(s)
            if n: return '__SWITCH_VALUE__' if n.startswith('<SWITCHTEMP>') else n
        elif cx.scope:
            best = None
            for (sc, sl, nm) in self.m.scopevars:
                if sl == s and sc in cx.scope:
                    if best is None or sc > best[0]: best = (sc, nm)
            if best:
                return '__SWITCH_VALUE__' if best[1].startswith('<SWITCHTEMP>') else best[1]
        return f'__TEMP_{s}__'

    def decl_text(self, d, cx):
        slot, typ, size, dims = d
        nm = self.slotname(slot, cx)
        if typ == 0x1032:
            st = self.m.structs.get(size); tn = st[0] if st else f'STRUCT_{size}'
        else:
            tn = DECLT.get(typ, f'TYPE_{typ:04X}')
        dd = ''.join(f'[{x}]' for x in dims)
        return f'STACK_VAR {tn} {nm}{dd}'

    # ---------- statements ----------
    def region(self, b, p, end):
        out = []
        while p < end:
            s = stmt(b, p)
            if 'body' in s: s['kids'] = self.region(b, *s['body'])
            out.append(s); p = s['end']
        return out

    def raw(self, b, a, e, ind, why):
        self.st['raw_bytes'] += e - a
        L = [f'{ind}// [RAW {why}] {e-a} bytes @0x{a:06X} (not decoded - see README)']
        for o in range(a, e, 32): L.append(f'{ind}//   {b[o:min(e,o+32)].hex(" ")}')
        return L

    def stmts(self, lst, cx, ind, loop=None, b=None, cont=None):
        """loop = (head_pos, after_loop_pos); cont = position control reaches after this list ends."""
        L = []; i = 0
        while i < len(lst):
            s = lst[i]; op = s['op']; nxt = lst[i+1] if i + 1 < len(lst) else None
            ncont = frozenset([nxt['pos']]) if nxt is not None else (cont or frozenset())   # natural continuation(s) of statement i
            self.st['stmts'] += 1
            try:
                if op == 0x4000:
                    if nxt is not None: L.append(f'{ind}// (end-of-block marker 0x4000)')
                elif op == 0x4001:
                    if not (nxt is None and cx.func and cont and (cont & cx.fends)): L.append(f'{ind}RETURN')
                elif op == 0x4002:
                    tg = s['target']
                    if i > 0 and lst[i-1]['op'] in (0x4001,) or (L and L[-1].strip().startswith('RETURN')): pass   # dead jump after RETURN
                    elif tg in ncont: pass                               # jump to natural successor: no-op
                    elif loop and tg in loop[1]: L.append(f'{ind}BREAK')
                    elif loop and tg == loop[0]: L.append(f'{ind}// jump back to loop head (CONTINUE-style; NetLinx has no CONTINUE)')
                    elif cx.func and tg in cx.fends: L.append(f'{ind}RETURN')
                    else:
                        L.append(f'{ind}// GOTO 0x{tg:06X}  (unstructured jump; no structured equivalent found) [confidence: low]')
                        self.st['gotos'] += 1
                elif op in (0x4003, 0x4004, 0x4005):
                    kids = s['kids']; last = kids[-1] if kids else None
                    cond = self.expr(s['cond'], cx)
                    if op == 0x4003 and last and last['op'] == 0x4002 and last['target'] == s['pos']:
                        L += self.loop('WHILE', cond, kids[:-1], s, cx, ind, b, L, ncont, last['pos'])
                    elif op in (0x4004, 0x4005):
                        kw = 'WHILE' if op == 0x4004 else 'LONG_WHILE'
                        body = kids[:-1] if last and last['op'] == 0x4002 and last['target'] == s['pos'] else kids
                        L += self.loop(kw, cond, body, s, cx, ind, b, L, ncont, last['pos'] if body is not kids else s['end'])
                        if op == 0x4005: L[-1] += '  // 0x4005: loop with runtime yield (LONG_WHILE; medium confidence)'
                    else:
                        tg = last['target'] if last and last['op'] == 0x4002 else None
                        j = i + 1
                        if tg is not None and tg >= s['end']:
                            while j < len(lst) and lst[j]['pos'] < tg: j += 1
                            ok = (j < len(lst) and lst[j]['pos'] == tg) or (j == len(lst) and cont and tg in cont)
                            T = frozenset([tg]) if j < len(lst) else cont
                        else: ok = False
                        if ok and j > i + 1:
                            L.append(f'{ind}IF ({cond})'); L.append(f'{ind}{{')
                            L += self.stmts(kids[:-1], cx, ind + '    ', loop, b, frozenset(T | {last['pos']})); L.append(f'{ind}}}')
                            els = lst[i+1:j]
                            if len(els) == 1 and els[0]['op'] == 0x4003:
                                sub = self.stmts(els, cx, ind, loop, b, T)
                                if sub and sub[0].startswith(f'{ind}IF'): sub[0] = f'{ind}ELSE ' + sub[0].lstrip()
                                L += sub
                            else:
                                L.append(f'{ind}ELSE'); L.append(f'{ind}{{')
                                L += self.stmts(els, cx, ind + '    ', loop, b, T); L.append(f'{ind}}}')
                            i = j; continue
                        L.append(f'{ind}IF ({cond})'); L.append(f'{ind}{{')
                        L += self.stmts(kids, cx, ind + '    ', loop, b, ncont); L.append(f'{ind}}}')
                elif op in (0x4006, 0x4007):
                    kw = 'PUSH' if op == 0x4006 else 'RELEASE'
                    L.append(f'{ind}{kw}[' + ', '.join(self.devitem(x, cx) for x in s['list']) + ']')
                    L.append(f'{ind}{{'); L += self.stmts(s['kids'], cx, ind + '    ', loop, b, ncont); L.append(f'{ind}}}')
                elif op == 0x4009:
                    txt, side = self.ref(s['expr'], cx)
                    for sd in side:
                        if sd[0] == 'decl': L.append(f'{ind}{self.decl_text(cx.decls[sd[1]], cx)}')
                        else: L.append(f'{ind}{sd[1]}  // stack-slot assign (3017)')
                    if txt: L.append(f'{ind}{txt}')
                elif op in CHANOPS:
                    L.append(f'{ind}{CHANOPS[op]}[' + ', '.join(self.devitem(x, cx) for x in s['args']) + ']')
                    if op == 0x4014: L[-1] += '  // opcode 0x4014 -> TOTAL_OFF (medium confidence)'
                elif op in (0x4016, 0x4017):
                    a = s['args']
                    L.append(f'{ind}{SENDOPS[op]} {self.expr(a[0], cx)}, ' + ', '.join(self.expr(x, cx) for x in a[1:]))
                elif op == 0x4018:
                    a = s['args']
                    L.append(f'{ind}SEND_LEVEL {self.devitem(a[0], cx)}, ' + ', '.join(self.expr(x, cx) for x in a[1:]))
                elif op in (0x4020, 0x4021):
                    wid = s['waitid']; wn = f" 'WAIT_{wid}'" if wid else ''
                    tm = self.expr(s['time'], cx)
                    if op == 0x4020: hdr = f'WAIT {tm}{wn}'
                    else:
                        c = self.expr(s['cond'], cx)
                        hdr = f'WAIT_UNTIL ({c}){wn}' if tm == '0' else f'TIMED_WAIT_UNTIL ({c}) {tm}{wn}'
                    if wid: hdr += f'   // wait name not stored in token; compiler id {wid}'
                    L.append(ind + hdr); L.append(f'{ind}{{')
                    kids = s['kids']; wc = frozenset([s['end']])
                    if kids and kids[-1]['op'] == 0x4000: wc = frozenset([kids[-1]['pos'], kids[-1]['end'], s['end']]); kids = kids[:-1]
                    L += self.stmts(kids, cx, ind + '    ', None, b, wc); L.append(f'{ind}}}')
                elif op in WAITCTL:
                    wid = s['waitid']
                    if wid == 0: L.append(f'{ind}{WAITCTL[op].replace("_WAIT", "_ALL_WAIT")}  // id 0 = all waits')
                    else: L.append(f"{ind}{WAITCTL[op]} 'WAIT_{wid}'")
                elif op == 0x4050:
                    a = s['args']; at = s['atype']
                    if len(a) != 2:
                        L += self.raw(b, s['pos'], s['end'], ind, f'assign type {at} with {len(a)} items'); i += 1; continue
                    lhs = self.devitem(a[0], cx) if at == 2 else self.expr(a[0], cx)
                    if at == 2: lhs = f'[{lhs}]'
                    rhs = self.expr(a[1], cx)
                    if lhs == '__RETURN__': cx.rettype = at
                    if lhs == '__RETURN__' and nxt is not None and (nxt['op'] == 0x4001 or (nxt['op'] == 0x4002 and nxt['target'] in cx.fends)):
                        L.append(f'{ind}RETURN {rhs}'); i += 2; continue
                    if lhs == '__RETURN__' and nxt is None and cont and (cont & cx.fends):
                        L.append(f'{ind}RETURN {rhs}'); i += 1; continue
                    L.append(f'{ind}{lhs} = {rhs}')
                    if at == 2: L[-1] += '  // channel/feedback assignment'
                elif op in DEVCTL:
                    L.append(f'{ind}{DEVCTL[op]}(' + ', '.join(self.devitem(x, cx) for x in items_safe(b, s)) + ')  // arg form medium confidence')
                else:
                    L += self.raw(b, s['pos'], s['end'], ind, f'opcode {op:#06x}')
            except Exception as e:
                L += self.raw(b, s['pos'], s['end'], ind, f'render error {e}')
            i += 1
        return L

    def loop(self, kw, cond, body, s, cx, ind, b, prev, after=None, backpos=None):
        L = []
        L.append(f'{ind}{kw} ({cond})'); L.append(f'{ind}{{')
        brk = set(after or ()) | {s['end']}
        L += self.stmts(body, cx, ind + '    ', (s['pos'], frozenset(brk)), b, frozenset([s['pos'], backpos if backpos is not None else s['pos']])); L.append(f'{ind}}}')
        # FOR heuristic: previous statement is X = init and last body stmt is X = X +/- k
        if kw == 'WHILE' and prev and body and body[-1]['op'] == 0x4050:
            inc = L[-2].strip()
            init = prev[-1].strip() if prev else ''
            mv = re.match(r'^([A-Za-z_][\w\.\[\]]*) = ', inc)
            if mv and init.startswith(mv.group(1) + ' = ') and re.search(re.escape(mv.group(1)) + r'\b', cond):
                prev.pop()
                L = [f'{ind}FOR ({init}; {cond}; {inc})', f'{ind}{{'] + L[2:-2] + [f'{ind}}}']
        return L

def items_safe(b, s):
    p = s['pos'] + 6; out = []
    try:
        while p < s['end'] and u16(b, p) != 0x1000:
            n, p = item(b, p); out.append(n)
    except Exception:
        out.append(('lit', b''))
    return out

def switchify(L):
    """Rebuild SWITCH/CASE from the compiler's <SWITCHTEMP> + IF/ELSE IF chain."""
    idx = 0
    while idx < len(L):
        mt = re.match(r'^(\s*)__SWITCH_VALUE__ = (.*)  // stack-slot assign \(3017\)$', L[idx])
        if not mt: idx += 1; continue
        I, expr = mt.group(1), mt.group(2); j = idx + 1; arms = []; ok = True; first = True
        while j < len(L):
            ln = L[j]
            mm = re.match('^' + re.escape(I) + r'(ELSE )?IF \(__SWITCH_VALUE__ == (.*)\)$', ln)
            if mm and first == (mm.group(1) is None): label = f'CASE {mm.group(2)}:'
            elif not first and ln == I + 'ELSE': label = 'DEFAULT:'
            else: break
            if j + 1 >= len(L) or L[j+1] != I + '{': ok = False; break
            k = j + 2
            while k < len(L) and L[k] != I + '}': k += 1
            if k >= len(L): ok = False; break
            arms.append((label, L[j+2:k])); j = k + 1; first = False
            if label == 'DEFAULT:': break
        if not arms or not ok:
            L[idx] = L[idx].replace('// stack-slot assign (3017)', '// SWITCH temp (SWITCH shape not rebuilt)'); idx += 1; continue
        new = [I + f'SWITCH ({expr})', I + '{']
        for label, body in arms:
            new += [I + '    ' + label, I + '    {'] + ['    ' + x for x in body] + [I + '    }']
        new.append(I + '}')
        L[idx:j] = new
    return L

def block_text(r, blk, cx, ind):
    m = r.m; b = m.code; a = m.coffs[blk]; e = m.cends[blk-1]
    r.st.setdefault('seen', set()).add(blk)
    if cx.func is None:
        import bisect
        j = bisect.bisect_left(m.lineinfo, (a, 0, 0)); sc = set()
        while j < len(m.lineinfo) and m.lineinfo[j][0] < e: sc.update(m.scopes_at.get(m.lineinfo[j][0], [])); j += 1
        cx.scope = sc
    try:
        lst = r.region(b, a, e)
    except Exception as ex:
        r.st['failed_blocks'] += 1
        return r.raw(b, a, e, ind, f'block {blk} parse error {ex}')
    r.st['decoded_bytes'] += e - a
    if lst and lst[-1]['op'] in (0x4000, 0x4001):
        cx.fends = {lst[-1]['pos'], e}
        if len(lst) > 1 and lst[-2]['op'] in (0x4000, 0x4001): cx.fends.add(lst[-2]['pos'])
    L = switchify(r.stmts(lst, cx, ind, None, b, frozenset(cx.fends | {e})))
    # strip trailing end marker / bare RETURN at end of handler
    while L and L[-1].strip() in ('RETURN',) and cx.func is None: L.pop()
    return L

def devlist_text(r, items, cx):
    return ', '.join(r.devitem(x, cx) for x in items)

def parse_events(m):
    b = m.s.get(0x121, b''); p = 0; ev = []
    from nlx_parse import items_until
    while p + 2 <= len(b):
        t = u16(b, p)
        if t == 0x5000: break
        L = u32(b, p+2); end = p + 2 + L; blk = u16(b, p+6); q = p + 8
        rec = {'type': t, 'blk': blk, 'pos': p}
        try:
            if t == 0x5003:
                rec['hold_flag'] = u16(b, q); q += 2
                rec['time'], q = item(b, q)
            if t == 0x500d:
                rec['tlid'] = u16(b, q); rec['items'] = []
            elif t == 0x500f:
                rec['items'] = items_until(b, q, end)
            else:
                rec['items'] = items_until(b, q, end)
        except Exception as e:
            rec['err'] = str(e); rec['rawb'] = b[p:end]
        ev.append(rec); p = end
    return ev

def var_decl(m, k, i, r, cx):
    nm = m.gname(k, i)
    if nm is None: return None, None
    rec = m.vrec(k, i)
    if rec is None: return nm, f'// {nm}: no value record'
    t = u16(rec, 0); flags = u16(rec, 2)
    try: val, ty = render_lit(rec, 0)
    except Exception: val, ty = '?', TNAME.get(t, hex(t))
    secret = bool(SECRET_RE.search(nm) or re.search(r'USER_?NAME|USERID|ACCOUNT', nm, re.I)) and t in (0x1011, 0x1012)
    if secret: val = "'<redacted: credential-like string>'"
    if t == 0x1032:
        st = m.structs.get(u16(rec, 6)); ty = st[0] if st else f'STRUCT_{u16(rec,6)}'
        return nm, ('VAR', f'{ty} {nm}')
    if t == 0x1033:
        dims = []; rr = rec
        while u16(rr, 0) in (0x1033, 0x1028, 0x1029, 0x102a) or u16(rr, 0) in SCALAR_ELT:
            dims.append(u32(rr, 8))
            if u16(rr, 0) in SCALAR_ELT: break
            if u16(rr, 0) != 0x1033:
                break
            rr = rr[0x18:]
        et = u16(rr, 0) if u16(rr,0) != 0x1033 else 0
        if et == 0x1032: tn = (m.structs.get(u16(rr, 6)) or [f'STRUCT_{u16(rr,6)}'])[0]
        else: tn = DECLT.get(et, TNAME.get(et, '?'))
        if et in (0x1028, 0x1029, 0x102a) or et in SCALAR_ELT: dims.append(u32(rr, 8))
        init = '' if u32(rec, 12) == 0 or et == 0x1032 else f' = {val}'
        return nm, ('VAR', f'{tn} {nm}' + ''.join(f'[{d}]' for d in dims) + init)
    if t in SCALAR_ELT or t in (0x1028, 0x1029, 0x102a):
        base = DECLT[t]; n = u32(rec, 8); ln = u32(rec, 12)
        init = f' = {val}' if ln else ''
        if flags == 3: return nm, ('CONST', f'{base} {nm}[{n}] = {val}' if t != 0x1011 else f'{nm} = {val}')
        return nm, ('VAR', f'{base} {nm}[{n}]{init}')
    if t == 0x1020 and flags == 3: return nm, ('DEV', f'{nm} = {val}')
    if flags == 3:
        return nm, ('CONST', f'{TNAME.get(t,"?")} {nm} = {val}' if t not in (0x1001,0x1003) else f'{nm} = {val}')
    tn = TNAME.get(t, '?')
    zero = val in ('0', '0:0:0', '{0:0:0,0}', '0.0')
    return nm, ('VAR', f'{tn} {nm}' + ('' if zero else f' = {val}'))

# ======================= emitter =======================
def newstats():
    return {'calls': collections.Counter(), 'argtypes': {}, 'raw_bytes': 0, 'decoded_bytes': 0, 'stmts': 0,
            'gotos': 0, 'failed_blocks': 0, 'blocks': 0, 'event_errs': 0}

def safe_fname(path):
    b = re.split(r'[\\/]', path)[-1]
    return re.sub(r'[^\w,\.\- ]', '_', b)

def gtype_of(m, text):
    base = re.match(r'^([A-Za-z_]\w*)(\[[^\]]*(?:\[[^\]]*\])?[^\]]*\])?$', text or '')
    if not base: return None
    nm = base.group(1)
    if base.group(2):
        rec = gtype_of(m, nm)
        return elem_type(rec) if rec is not None and u16(rec, 0) in (0x1033, 0x1028, 0x1029, 0x102a) else (
            None if rec is None or u16(rec, 0) not in SCALAR_ELT else bytes(struct.pack('>HHH', SCALAR_ELT[u16(rec, 0)], 1, 0)) + b'\0' * 8)
    if not hasattr(m, '_nameidx'):
        m._nameidx = {}
        for k in (2, 1):
            for i, n in m.g[k].items():
                m._nameidx[n.split('^')[-1]] = (k, i)
                if n.startswith('^'): m._nameidx[n[1:]] = (k, i)
    ki = m._nameidx.get(nm)
    return m.vrec(*ki) if ki else None

def param_decl(m, fn, slot, pname, st, cxm=None, _depth=0):
    ev = st['argtypes'].get(fn, {}).get(slot, [])
    vals = [t for t in ev if isinstance(t, int) and t > 0]
    refs = [t[1] for t in ev if isinstance(t, tuple)]
    for rtxt in refs:
        if '[' in rtxt: continue
        rec = gtype_of(m, rtxt)
        if rec is not None:
            t = u16(rec, 0)
            if t == 0x1032:
                stn = m.structs.get(u16(rec, 6)); return f'{stn[0] if stn else "STRUCT"} {pname}', 'high', u16(rec, 6)
            if t in SCALAR_ELT or t in (0x1028, 0x1029, 0x102a): return f'{DECLT[t]} {pname}[]', 'high', rec
            if t == 0x1033:
                et = elem_type(rec)
                if et is not None and u16(et, 0) == 0x1032:
                    stn = m.structs.get(u16(et, 6)); return f'{stn[0] if stn else "STRUCT"} {pname}[]', 'high', rec
                return f'/*?type*/ {pname}[][]', 'medium', rec
            if t in DECLT: return f'{DECLT[t]} {pname}', 'high', REC_BUILTIN.get(t)
    if vals:
        t = collections.Counter(vals).most_common(1)[0][0]
        return {1: f'INTEGER {pname}', 3: f'DEV {pname}', 4: f'CHAR {pname}[]', 5: f'DEV {pname}[]',
                6: f'/*STRUCT?*/ {pname}', 7: f'INTEGER {pname}[]'}[t], 'low' if t in (1, 7) else 'medium', ('DEV' if t == 3 else None)
    # 2026-12-06: param passed unchanged to another function whose matching param is typed with high confidence
    if _depth < 3:
        for callee, cs in sorted(st['argtypes'].get('__fwd__', {}).get((fn, pname), ())):
            cn = m.params.get(callee, {}).get(cs)
            if cn is None: continue
            d, c, ct = param_decl(m, callee, cs, cn, st, _depth=_depth + 1)
            if c in ('high', 'forwarded-high'):
                return d.replace(cn, pname, 1), 'forwarded-high', ct
    up = pname.upper()
    if up.startswith('DV'): return f'DEV {pname}', 'naming-convention', 'DEV'
    if up.startswith('DC'): return f'DEVCHAN {pname}', 'naming-convention', 'DEVCHAN'
    if up.startswith('STR') or up.startswith('C'): return f'CHAR {pname}[]', 'naming-convention', None
    return f'INTEGER {pname}', 'unknown', None

def decompile(tkn, outdir, prior=None):
    names, secs, bymod = tkn_sections.load(tkn)
    mods = {}; inst = {}
    for (num, nm), sx in bymod.items():
        if num is None:
            for t, p in records(sx.get(0x130, b'')): inst[u16(p, 0)] = cstr(p[2:])
            continue
        mods[num] = Module(num, nm, sx)
    main = mods[1]
    os.makedirs(outdir, exist_ok=True)
    report = {'modules': {}}
    allstats = {}
    for num in sorted(mods):
        m = mods[num]; st = newstats(); r = R(m, st); allstats[num] = st
        if prior: st['argtypes'] = prior[num]['argtypes']
        perfile = collections.defaultdict(lambda: collections.defaultdict(list))  # file -> section -> [(order, lines)]
        localvars = collections.defaultdict(list)
        # ---- variables / constants ----
        for k in (1, 2):
            for i in sorted(m.g[k], key=lambda x: m.symorder[k].get(x, 0)):
                rawn = m.g[k][i]
                nm, d = var_decl(m, k, i, r, None)
                if nm is None or d is None: continue
                if nm == '___RESERVED___': continue
                f = m.symfile[k].get(i, 0)
                if isinstance(d, str): perfile[f]['VAR'].append((m.symorder[k].get(i, 0), [d])); continue
                kind, txt = d
                fnn = rawn.split('^')[0]
                if k == 2:
                    rec = m.vrec(k, i); flg = u16(rec, 2) if rec else 4
                    kw = 'PERSISTENT ' if flg & 8 else ''
                    if fnn:  # LOCAL_VAR of function
                        localvars[fnn].append(f'LOCAL_VAR {kw}{txt}'); continue
                    perfile[f]['VAR'].append((m.symorder[k].get(i, 0), [f'{kw}{txt}']))
                else:
                    if kind == 'VAR': txt = 'VOLATILE ' + txt
                    perfile[f][kind].append((m.symorder[k].get(i, 0), [txt]))
        # ---- functions ----
        fbodies = {}
        for blk, (fn, fi, ln) in m.funcs.items():
            cx = Ctx(m, fn); st['blocks'] += 1
            if prior:
                for ps_, pn_ in m.params.get(fn, {}).items():
                    if ps_ == 1: continue
                    _, _, ct = param_decl(m, fn, ps_, pn_, st)
                    if ct is not None: cx.slottypes[('param', ps_)] = ct
            body = block_text(r, blk, cx, '    ')
            fbodies[blk] = (cx, body)
        for blk, (fn, fi, ln) in m.funcs.items():
            cx, body = fbodies[blk]
            ps = {k: v for k, v in m.params.get(fn, {}).items() if k != 1}; plist = []; conf = []
            for s in sorted(ps):
                d, c, _ = param_decl(m, fn, s, ps[s], st)
                if c in ('naming-convention', 'unknown', 'low') and not d.endswith('[]') and any(re.search(r'\b' + re.escape(ps[s]) + r'\[', x) for x in body):
                    d += '[]'
                plist.append(d); conf.append(f'{ps[s]}:{c}')
            rt = {1: 'INTEGER ', 4: 'CHAR[] ', 3: 'DEV ', 6: 'STRUCT ', 7: 'INTEGER[] '}.get(cx.rettype, '')
            rconf = 'inferred from RETURN statement kind; width unknown'
            if cx.retdecl:
                _, rtyp, rsz, rdims = cx.retdecl
                if rtyp == 0x1032: rt = (m.structs.get(rsz) or ['STRUCT'])[0] + ' '
                else: rt = DECLT.get(rtyp, f'TYPE_{rtyp:04X}') + ''.join(f'[{d}]' for d in rdims) + ' '
                rconf = 'from return-slot declaration (exact)'
            while body and body[-1].strip() == 'RETURN': body.pop()
            hdr = [f'// ---- {fn}  (code block {blk}, source line {ln})']
            if rt: hdr.append(f'//   return type {rt.strip()}: {rconf}')
            if plist: hdr.append('//   param types inferred from call sites: ' + ', '.join(conf))
            if cx.uncertain: hdr.append('//   NOTE: ' + '; '.join(sorted(cx.uncertain)))
            hdr.append(f'DEFINE_FUNCTION {rt}{fn}(' + ', '.join(plist) + ')')
            lv = [f'    {x}' for x in localvars.get(fn, [])]
            perfile[fi]['FUNC'].append((ln, hdr + ['{'] + lv + body + ['}', '']))
        # ---- start / program ----
        b120 = m.s.get(0x120, b''); p = 0
        while p + 4 <= len(b120):
            t, blk = u16(b120, p), u16(b120, p+2); p += 4
            if t == 0x5200: break
            if blk == 0 or blk > m.ncode: continue
            cx = Ctx(m); st['blocks'] += 1
            fi, ln = m.block_fileline(blk)
            sec = 'START' if t == 0x5201 else 'PROGRAM'
            perfile[fi][sec].append((ln, [f'// block {blk}, source line {ln}'] + block_text(r, blk, cx, '') + ['']))
        # ---- events ----
        evs = parse_events(m); groups = []
        for e in evs:
            fam = EVT.get(e['type'], (f'EVENT_{e["type"]:04X}', None))
            if 'err' in e:
                st['event_errs'] += 1
                fi, ln = m.block_fileline(e['blk'])
                perfile[fi]['EVENT'].append((ln, [f'// [RAW event record {e["type"]:#06x} not decoded: {e["err"]}]',
                                                  '// ' + e['rawb'].hex(' ')]))
                continue
            cx0 = Ctx(m)
            if e['type'] == 0x500d:
                cands = m.tlnames.get(e['tlid'], [])
                dl = cands[0] + (f' /* or {",".join(cands[1:])} (same value {e["tlid"]}) */' if len(cands) > 1 else '') if cands else str(e['tlid'])
            else:
                dl = devlist_text(r, e['items'], cx0)
            if groups and groups[-1]['fam'] == fam[0] and groups[-1]['dl'] == dl and fam[1] and \
               fam[1] not in [x[0] for x in groups[-1]['h']]:
                groups[-1]['h'].append((fam[1], e))
            else:
                groups.append({'fam': fam[0], 'dl': dl, 'h': [(fam[1], e)]})
        merged = []
        for g in groups:
            sig = (g['fam'], tuple((h, e['blk'], e.get('hold_flag'), str(e.get('time'))) for h, e in g['h']))
            if merged and merged[-1]['sig'] == sig: merged[-1]['dls'].append(g['dl'])
            else: g['sig'] = sig; g['dls'] = [g['dl']]; merged.append(g)
        for g in merged:
            fi, ln = 0, 0
            for _, e_ in g['h']:
                fi, ln = m.block_fileline(e_['blk'])
                if fi: break
            L = [f'{g["fam"]}[{d}]' for d in g['dls']] + ['{']
            for h, e in g['h']:
                cx = Ctx(m); st['blocks'] += 1
                body = block_text(r, e['blk'], cx, '        ' if h else '    ')
                if h:
                    hh = h
                    if h == 'HOLD':
                        tm = r.expr(e['time'], cx); hh = f'HOLD[{tm}' + (', REPEAT' if e.get('hold_flag') else '') + ']'
                        if e.get('hold_flag') not in (0, 1): hh += f' /*flag {e["hold_flag"]}*/'
                    L += [f'    {hh}:', '    {'] + body + ['    }']
                else:
                    L += body
            L += ['}', '']
            perfile[fi]['EVENT'].append((ln, L))
        # ---- structs (DEFINE_TYPE) -> put into file 0 bucket (types) ----
        if m.structs:
            TL = []
            for sid in sorted(m.structs):
                sn, mem = m.structs[sid]
                if sn in BUILTIN_STRUCTS: continue
                sample = m.struct_sample.get(sid)
                TL.append(f'STRUCTURE {sn}'); TL.append('{')
                for mi in sorted(mem):
                    mr = struct_member_type(sample, mi) if sample is not None else None
                    TL.append('    ' + (rec_typedecl(m, mr, mem[mi]) if mr is not None else f'/*?type - no instance found*/ {mem[mi]}'))
                TL += ['}', '']
            report['modules'].setdefault(num, {})['types'] = TL
        # ---- write files ----
        report['modules'].setdefault(num, {}).update({'name': m.name, 'perfile': perfile, 'files': m.files})
    return mods, inst, report, allstats, main

SECTION_ORDER = [('DEV', 'DEFINE_DEVICE'), ('CONST', 'DEFINE_CONSTANT'), ('VAR', 'DEFINE_VARIABLE'),
                 ('FUNC', None), ('START', 'DEFINE_START'), ('EVENT', 'DEFINE_EVENT'), ('PROGRAM', 'DEFINE_PROGRAM')]
BANNER = """(*  RECONSTRUCTED NetLinx SOURCE - decompiled from compiled token {tkn}
    Generated {when} by scripts/nlx_decomp.py.
    ** UNCOMPILED AND UNTESTED ** - no NetLinx compiler was available; do not load onto a master
    without review in NetLinx Studio. Original comments, whitespace, wait names, SWITCH/SELECT shape and
    exact integer widths of function returns are not stored in the token and could not be recovered.
    Original source file: {src}
*)"""

def emit_file(path, title, src, sections, extra_top=None, tkn='', when=''):
    L = [BANNER.format(tkn=tkn, when=when, src=src), '']
    if title: L += [title, '']
    if extra_top: L += extra_top + ['']
    for key, hdr in SECTION_ORDER:
        items = sorted(sections.get(key, []), key=lambda x: x[0])
        if not items: continue
        if hdr: L += [hdr, '']
        for _, lines in items: L += lines
        L.append('')
    with open(path, 'w') as f: f.write('\n'.join(L) + '\n')

def write_all(tkn, outdir):
    import datetime
    when = datetime.datetime.now().strftime('%Y-%m-%d %H:%M CT')
    _, _, _, prior, _ = decompile(tkn, outdir)
    mods, inst, report, allstats, main = decompile(tkn, outdir, prior)
    written = []
    # module-instance args from main 0x114
    m114 = main.s.get(0x114, b''); args114 = {}
    if m114:
        n, offs = table(m114); rm = R(main, allstats[1])
        for i in range(1, n+1):
            try: nd, _ = item(m114, offs[i]); args114[i] = rm.expr(nd, Ctx(main))
            except Exception as e: args114[i] = f'/*arg {i} undecoded*/'
    modlines = []
    for num in sorted(mods):
        if num == 1: continue
        m = mods[num]; b113 = m.s.get(0x113, b'')
        cnt = u32(b113, 0) if b113 else 0
        idxs = [u16(b113, 4+4*k+2) for k in range(cnt)]
        a = [args114.get(x, '?') for x in idxs]
        modlines.append(f"DEFINE_MODULE '{m.name}' {inst.get(num, 'MDL'+str(num))}(" + ', '.join(a) + ')')
        report['modules'][num]['modargs'] = a
    for num in sorted(mods):
        m = mods[num]; rep = report['modules'][num]; perfile = rep['perfile']
        isMain = num == 1
        base = outdir if isMain else os.path.join(outdir, 'modules', safe_fname(m.name).replace(',', '_').replace(' ', '_'))
        os.makedirs(base, exist_ok=True)
        mainfile = None
        for fi, path in m.files.items():
            bn = safe_fname(path)
            if bn.lower().startswith(m.name.lower().split(',')[0].lower()) and bn.lower().endswith('.axs'): mainfile = fi
        incs = []
        for fi in sorted(perfile):
            if fi == mainfile: continue
            path = m.files.get(fi, f'unknown_file_{fi}')
            bn = safe_fname(path)
            if bn.lower() == 'netlinx.axi':
                continue
            outn = bn if bn.lower().endswith('.axi') else bn + '.axi'
            emit_file(os.path.join(base, outn), f"PROGRAM_NAME='{os.path.splitext(bn)[0]}'  // include (file index {fi})",
                      path, perfile[fi], tkn=os.path.basename(tkn), when=when)
            written.append(os.path.join(base, outn)); incs.append(f"#INCLUDE '{os.path.splitext(bn)[0]}'")
        if isMain:
            top = ["// Include order below follows the token's file-index order (nesting of includes is not recorded)."]
            top += incs + [''] + ['DEFINE_TYPE', ''] + rep.get('types', []) + \
                   ['// ---- module instances (args recovered from token section 0x114) ----', 'DEFINE_MODULE_PLACEHOLDER']
            src_name = m.files.get(mainfile) or m.name or 'main'
            stem = safe_fname(os.path.basename(str(src_name))).replace(' ', '_')
            if stem.lower().endswith('.axs'):
                stem = stem[:-4]
            if not stem or stem == '?':
                stem = safe_fname(m.name).replace(' ', '_') or 'main'
            fn = os.path.join(base, stem + '.axs')
            secs = perfile.get(mainfile, {})
            emit_file(fn, "PROGRAM_NAME='%s'" % stem, m.files.get(mainfile, '?'), secs, top,
                      tkn=os.path.basename(tkn), when=when)
            txt = open(fn).read().replace('DEFINE_MODULE_PLACEHOLDER', '\n'.join(modlines) if modlines else '// (none)')
            open(fn, 'w').write(txt)
        else:
            pn = [m.paramnames[k] for k in sorted(m.paramnames)]
            a = rep.get('modargs', [])
            ptxt = []
            for k, nm in zip(sorted(m.paramnames), pn):
                arg = a[k-1] if k-1 < len(a) else ''
                rec = gtype_of(main, arg)
                if rec is not None:
                    t = u16(rec, 0)
                    if t in SCALAR_ELT or t in (0x1028, 0x1029, 0x102a): ptxt.append(f'{DECLT[t]} {nm}[]')
                    elif t in DECLT: ptxt.append(f'{DECLT[t]} {nm}')
                    else: ptxt.append(nm)
                else: ptxt.append(f'/*type?*/ {nm}')
            title = f"MODULE_NAME='{m.name}'(" + ', '.join(ptxt) + ')'
            title += '\n// caller passes: ' + ', '.join(f'{n}<-{x}' for n, x in zip(pn, a))
            fn = os.path.join(base, safe_fname(m.name).replace(' ', '_') + '.axs')
            top = (incs + ['', 'DEFINE_TYPE', ''] + rep.get('types', [])) if incs or rep.get('types') else None
            emit_file(fn, title, m.files.get(mainfile, '?'), perfile.get(mainfile, {}), top, tkn=os.path.basename(tkn), when=when)
        written.append(fn)
    return mods, inst, report, allstats, written

if __name__ == '__main__':
    tkn, out = sys.argv[1], sys.argv[2]
    mods, inst, report, allstats, written = write_all(tkn, out)
    tot = collections.Counter()
    for num, st in allstats.items():
        for k in ('raw_bytes', 'decoded_bytes', 'stmts', 'gotos', 'failed_blocks', 'blocks', 'event_errs'): tot[k] += st[k]
        print(num, mods[num].name, {k: st[k] for k in ('raw_bytes','decoded_bytes','stmts','gotos','failed_blocks','blocks','event_errs')})
    print('TOTAL', dict(tot)); print(len(written), 'files')
    json.dump({'total': dict(tot), 'per_module': {mods[n].name: {k: v for k, v in s.items() if k not in ('calls','argtypes','seen')} for n, s in allstats.items()}},
              open(os.path.join(out, 'coverage.json'), 'w'), indent=1)
