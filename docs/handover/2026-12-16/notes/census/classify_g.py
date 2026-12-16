import json, re, collections
d = json.load(open('persist_uses.json'))
plist = [l.strip() for l in open('~/.claude/projects/-home-emoore-CIRISEdge/handover-47/persist_surface_at_6aa15008.txt') if l.startswith('ciris_persist')]
def region(f, ln, cls):
    if cls in ('test', 'harness'): return 'test'
    if re.match(r'src/(rooms/mls/|mesh/wire/mls|store_port/mls\.rs|store_port/persist/mls\.rs|store_port/persist/live_mls|mesh/node/wire_witness_mls)', f): return 'mls'
    if f == 'src/store_port/persist.rs' and 2772 <= ln <= 2900: return 'mls'
    if re.match(r'src/(mesh/hidden/|mesh/wire/hidden\.rs)', f): return 'hidden'
    if re.match(r'src/(reachability|runtime_budget|transport/av_backpressure)\.rs', f): return 'T2'
    if f == 'src/store_port/persist/blobs/chunks.rs' and 700 <= ln <= 764: return 'T7'
    return 'live'
def verdict(occ):
    rs = set(region(*o) for o in occ)
    if 'live' in rs: return 'LIVE', rs
    if rs == {'test'}: return 'TEST-ONLY', rs
    if rs <= {'test', 'mls'}: return 'MLS-ONLY' + ('' if rs == {'mls'} else ' (+tests)'), rs
    if rs <= {'test', 'hidden'}: return 'HIDDEN-ONLY', rs
    if rs <= {'test', 'T7'}: return 'T7-ONLY', rs
    return 'REMOVABLE:' + '+'.join(sorted(rs)), rs
uses = d['uses']
# normalise: persist list entries may be prefixes of fuller paths; an entry is "reached" via any use path equal to it or extending it
rows = []
allpaths = set(uses) | set(plist)
for p in sorted(allpaths):
    occ = []
    for q, o in uses.items():
        if q == p or q.startswith(p + '::'): occ += o
    if not occ:
        rows.append((p, 'NOT FOUND at HEAD', '', p in plist)); continue
    v, rs = verdict(occ)
    where = sorted(set('%s:%d' % (f, l) for f, l, c in occ))
    rows.append((p, v, ', '.join(where[:3]) + (' (+%d)' % (len(where) - 3) if len(where) > 3 else ''), p in plist))
meth = []
for m, occ in sorted(d['meth'].items()):
    v, rs = verdict(occ)
    where = sorted(set('%s:%d' % (f, l) for f, l, c in occ))
    meth.append((m, v, ', '.join(where[:3]) + (' (+%d)' % (len(where) - 3) if len(where) > 3 else '')))
json.dump(dict(rows=rows, meth=meth), open('g.json', 'w'))
c = collections.Counter(r[1] for r in rows); print(c)
print(collections.Counter(r[1] for r in rows if r[3]))
print(collections.Counter(m[1] for m in meth))
for r in rows:
    if r[1] != 'LIVE': print(r[1], r[0], '|', r[2], '| inlist' if r[3] else '')
