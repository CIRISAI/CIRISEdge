import os, re, sys, json, collections
src = open('scan.py').read().split("PUB_RE = ")[0]
exec(src)
ROOT = "~/edge-wt-1131"

def expand(prefix, body):
    """expand a use-tree body (text after prefix::) into full paths"""
    body = body.strip()
    if body.startswith('{'):
        inner = body[1:body.rfind('}')]
        parts, depth, cur = [], 0, ''
        for ch in inner:
            if ch == '{': depth += 1
            if ch == '}': depth -= 1
            if ch == ',' and depth == 0:
                parts.append(cur); cur = ''
            else: cur += ch
        parts.append(cur)
        out = []
        for p in parts:
            p = p.strip()
            if not p: continue
            out += expand(prefix, p)
        return out
    m = re.match(r'([A-Za-z_0-9:]+?)(?:::(\{.*\}|\*))?(?:\s+as\s+\w+)?$', body, re.S)
    if not m: return [prefix + '::' + body]
    head = m.group(1)
    if head == 'self': return [prefix]
    if m.group(2) and m.group(2).startswith('{'):
        return expand(prefix + '::' + head, m.group(2))
    if m.group(2) == '*': return [prefix + '::' + head + '::*']
    return [prefix + '::' + head]

uses = collections.defaultdict(list)  # path -> [(file,line,cls)]
meth = collections.defaultdict(list)
for p, d in files.items():
    rp = os.path.relpath(p, ROOT)
    m = d['masked']; lc = d['lineclass']
    def cls_at(pos):
        ln = line_of(m, pos)
        return ln, (lc[ln] if ln < len(lc) else d['fileclass'])
    taken = []
    for mm in re.finditer(r'\buse\s+ciris_persist::', m):
        e = m.find(';', mm.end())
        body = re.sub(r'\s+', ' ', m[mm.end():e])
        ln, c = cls_at(mm.start())
        for path in expand('ciris_persist', body):
            uses[path].append((rp, ln, c))
        taken.append((mm.start(), e))
    for mm in re.finditer(r'\bciris_persist(?:::[A-Za-z_][A-Za-z0-9_]*)+', m):
        if any(a <= mm.start() <= b for a, b in taken): continue
        ln, c = cls_at(mm.start())
        uses[mm.group(0)].append((rp, ln, c))
    # engine method calls
    for mm in re.finditer(r'\bengine(?:\(\))?\s*\.\s*([a-z_][a-z0-9_]*)\s*(?:::<[^>]*>)?\s*\(', m):
        ln, c = cls_at(mm.start())
        meth['Engine::' + mm.group(1)].append((rp, ln, c))
json.dump(dict(uses=uses, meth=meth), open('persist_uses.json', 'w'))
print(len(uses), len(meth))
