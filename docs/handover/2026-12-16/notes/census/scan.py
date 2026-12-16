#!/usr/bin/env python3
"""Census scanner: classify edge src lines test/non-test via module tree, list pub items, count uses."""
import os, re, sys, json, collections

ROOT = "~/edge-wt-1131"
SERVER = "~/CIRISServer-07"


def mask(src):
    """Replace comments and string/char literal contents with spaces, keep newlines."""
    out = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if src.startswith("//", i):
            j = src.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i)); i = j; continue
        if src.startswith("/*", i):
            depth, j = 1, i + 2
            while j < n and depth:
                if src.startswith("/*", j): depth += 1; j += 2
                elif src.startswith("*/", j): depth -= 1; j += 2
                else: j += 1
            out.append(re.sub(r"[^\n]", " ", src[i:j])); i = j; continue
        m = re.match(r'b?r(#*)"', src[i:i + 300])
        if m and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")):
            hashes = m.group(1)
            end = src.find('"' + hashes, i + m.end())
            end = n if end < 0 else end + 1 + len(hashes)
            out.append('"' + re.sub(r"[^\n]", " ", src[i + 1:end - 1]) + '"'); i = end; continue
        if c == '"' or (c == 'b' and src.startswith('b"', i) and (i == 0 or not (src[i-1].isalnum() or src[i-1]=='_'))):
            start = i
            j = i + (2 if c == 'b' else 1)
            while j < n and src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            out.append('"' + re.sub(r"[^\n]", " ", src[start + 1:j]) + '"'); i = j + 1; continue
        if c == "'":
            m = re.match(r"'(\\.[^']*|[^\\'])'", src[i:i + 12])
            if m:
                out.append("' '" + " " * (m.end() - 3)); i += m.end(); continue
        out.append(c); i += 1
    return "".join(out)


def line_of(text, pos):
    return text.count("\n", 0, pos) + 1


ATTR_RE = re.compile(r"#\[")


def item_end(masked, pos):
    """From pos (start of an item), return offset just past the item (matching } or ;)."""
    depth = 0
    i = pos
    n = len(masked)
    while i < n:
        ch = masked[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        elif ch == ";" and depth == 0:
            return i + 1
        i += 1
    return n


def skip_attr(masked, pos):
    """pos at '#['; return pos after the matching ']'."""
    depth = 0
    i = pos + 1
    while i < len(masked):
        if masked[i] == "[": depth += 1
        elif masked[i] == "]":
            depth -= 1
            if depth == 0: return i + 1
        i += 1
    return i


def attrs_and_items(masked):
    """Yield (attr_texts, item_start, item_end) for every attribute-run in the file."""
    res = []
    for m in re.finditer(r"#\[", masked):
        pass
    return res


def classify_cfg(attr):
    a = attr.replace(" ", "")
    if not a.startswith("#[cfg("):
        if a.startswith("#[test]") or a.startswith("#[tokio::test"):
            return "test"
        return None
    if "not(test" in a:
        return None
    if re.search(r"\btest\b", a):
        if "any(" in a:
            return "harness"   # any(test, feature = ...): test-support compiled in some prod feature builds
        return "test"
    return None


files = {}  # path -> dict(masked, raw, lineclass[list], fileclass)


def load(path):
    raw = open(path, encoding="utf-8").read()
    return raw, mask(raw)


def walk(path, fileclass, moddir):
    """moddir: directory in which child modules of this file live."""
    if path in files or not os.path.exists(path):
        return
    raw, m = load(path)
    nlines = raw.count("\n") + 1
    lineclass = [fileclass] * (nlines + 2)
    files[path] = dict(raw=raw, masked=m, lineclass=lineclass, fileclass=fileclass)
    if fileclass == "prod" and re.search(r"#!\[cfg\(test\)\]", m):
        for k in range(len(lineclass)): lineclass[k] = "test"
        files[path]["fileclass"] = "test"; fileclass = "test"
    # attribute-gated items
    i = 0
    while True:
        mm = re.compile(r"#\[").search(m, i)
        if not mm: break
        start = mm.start()
        # inner attribute #![...] skip
        if start > 0 and m[start - 1] == "!":
            i = mm.end(); continue
        # collect a run of attributes
        attrs = []
        j = start
        while True:
            while j < len(m) and m[j] in " \t\r\n": j += 1
            if m.startswith("#[", j):
                e = skip_attr(m, j); attrs.append(m[j:e]); j = e
            else:
                break
        cls = None
        for a in attrs:
            c = classify_cfg(a)
            if c == "test": cls = "test"; break
            if c == "harness": cls = cls or "harness"
        end = item_end(m, j)
        if cls and fileclass == "prod":
            l0, l1 = line_of(m, start), line_of(m, end)
            for k in range(l0, l1 + 1): lineclass[k] = cls
        i = j if not cls else end
        # child module declarations handled below
    # child modules
    for mm in re.finditer(r"(?m)^[ \t]*(?:pub(?:\([^)]*\))?[ \t]+)?mod[ \t]+([a-z_0-9]+)[ \t]*;", m):
        name = mm.group(1)
        ln = line_of(m, mm.start())
        # look back for #[path] and cfg attrs in raw preceding lines
        back = raw.split("\n")[max(0, ln - 6):ln - 1]
        pth = None
        for b in reversed(back):
            if not b.strip().startswith("#["): break
            pm = re.search(r'#\[path\s*=\s*"([^"]+)"\]', b)
            if pm: pth = pm.group(1)
        cls = lineclass[ln] if fileclass == "prod" else fileclass
        if pth:
            child = os.path.normpath(os.path.join(os.path.dirname(path), pth))
            # #[path] in non-mod-rs files is relative to the dir of the file... rustc: relative to
            # the directory containing the current file for mod.rs/lib.rs; otherwise to dir/<stem>/
            if not os.path.exists(child):
                child = os.path.normpath(os.path.join(moddir, pth))
            cdir = os.path.join(os.path.dirname(child), name)
        else:
            cand = [os.path.join(moddir, name + ".rs"), os.path.join(moddir, name, "mod.rs")]
            child = next((c for c in cand if os.path.exists(c)), cand[0])
            cdir = os.path.join(moddir, name)
        if child.endswith("mod.rs"):
            cdir = os.path.dirname(child)
        walk(child, cls if cls != "prod" else "prod", cdir)


walk(os.path.join(ROOT, "src/lib.rs"), "prod", os.path.join(ROOT, "src"))

allrs = set()
for dp, dn, fn in os.walk(os.path.join(ROOT, "src")):
    for f in fn:
        if f.endswith(".rs"): allrs.add(os.path.join(dp, f))
unreached = sorted(allrs - set(files))

PUB_RE = re.compile(r"(?m)^([ \t]*)pub[ \t]+(?:(?:unsafe|async|const|extern[ \t]+\"[^\"]*\")[ \t]+)*(fn|struct|enum|trait|const|static|type|mod|union)[ \t]+([A-Za-z_][A-Za-z0-9_]*)")
items = []
for p, d in files.items():
    m = d["masked"]
    for mm in PUB_RE.finditer(m):
        kind, name = mm.group(2), mm.group(3)
        if kind == "fn" and name in ("const",): continue
        ln = line_of(m, mm.start())
        cls = d["lineclass"][ln]
        items.append(dict(file=os.path.relpath(p, ROOT), line=ln, kind=kind, name=name, cls=cls,
                          indent=len(mm.group(1))))

# Corpora (masked)
USE_RE = re.compile(r"(?m)^[ \t]*(?:pub(?:\([^)]*\))?[ \t]+)?use[ \t]")
def corpus_lines():
    for p, d in files.items():
        m = d["masked"]
        uselines = set()
        for mm in USE_RE.finditer(m):
            e = m.find(";", mm.start())
            for k in range(line_of(m, mm.start()), line_of(m, e) + 1): uselines.add(k)
        lines = m.split("\n")
        for i, l in enumerate(lines, 1):
            c = d["lineclass"][i] if i < len(d["lineclass"]) else d["fileclass"]
            if i in uselines: c = c + "_use"
            yield os.path.relpath(p, ROOT), i, c, l


edge_counts = collections.defaultdict(lambda: collections.Counter())
WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
names = set(it["name"] for it in items)
defsite = set((it["file"], it["line"], it["name"]) for it in items)
for f, i, cls, l in corpus_lines():
    for w in WORD.findall(l):
        if w in names:
            if (f, i, w) in defsite: continue
            edge_counts[w][cls] += 1


def scan_tree(base, sub):
    c = collections.Counter()
    for s in sub:
        for dp, dn, fn in os.walk(os.path.join(base, s)):
            if "/target" in dp: continue
            for f in fn:
                if not f.endswith(".rs"): continue
                try:
                    t = mask(open(os.path.join(dp, f), encoding="utf-8", errors="replace").read())
                except Exception:
                    continue
                for w in WORD.findall(t):
                    if w in names: c[w] += 1
    return c

bench_c = scan_tree(ROOT, ["benches", "tools"])
srv_src = scan_tree(SERVER, ["src", "build.rs"] if os.path.exists(SERVER + "/build.rs") else ["src"])
srv_other = scan_tree(SERVER, ["tests", "benches", "examples"])

# alias resolution: `X as Y` in any use statement anywhere (edge + server) folds Y's counts into X
alias = collections.defaultdict(set)
for p, d in files.items():
    for mm in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\s+as\s+([A-Za-z_][A-Za-z0-9_]*)", d["masked"]):
        if mm.group(1) in names and mm.group(2) != "_": alias[mm.group(1)].add(mm.group(2))
anames = set(y for v in alias.values() for y in v)
names |= anames
edge_counts2 = collections.defaultdict(lambda: collections.Counter())
for f, i, cls, l in corpus_lines():
    for w in WORD.findall(l):
        if w in anames: edge_counts2[w][cls] += 1
bench_c2 = scan_tree(ROOT, ["benches", "tools"]); srv_src2 = scan_tree(SERVER, ["src"]); srv_other2 = scan_tree(SERVER, ["tests", "benches", "examples"])
for x, ys in alias.items():
    for y in ys:
        edge_counts[x].update(edge_counts2[y]); bench_c[x] += bench_c2[y]; srv_src[x] += srv_src2[y]; srv_other[x] += srv_other2[y]
ndefs = collections.Counter(it["name"] for it in items)
out = []
for it in items:
    n = it["name"]
    ec = edge_counts[n]
    it.update(prod=ec["prod"], prod_use=ec["prod_use"], harness=ec["harness"]+ec["harness_use"], test=ec["test"]+ec["test_use"], bench=bench_c[n],
              srv=srv_src[n], srv_tests=srv_other[n], ndefs=ndefs[n], alias=sorted(alias.get(n, [])))
    out.append(it)

json.dump(dict(items=out, unreached=[os.path.relpath(u, ROOT) for u in unreached],
               fileclass={os.path.relpath(p, ROOT): d["fileclass"] for p, d in files.items()}),
          open(sys.argv[1] if len(sys.argv) > 1 else "scan.json", "w"), indent=0)
print("files", len(files), "unreached", len(unreached), "items", len(items))

# ---- module-level: external (other-file) references to each prod file's items and module name
if os.environ.get("MODSCAN"):
    perfile = collections.defaultdict(lambda: collections.Counter())  # name -> Counter(file->count) prod only non-use
    for f, i, cls, l in corpus_lines():
        if cls not in ("prod",): continue
        for w in WORD.findall(l):
            if w in names and (f, i, w) not in defsite:
                perfile[w][f] += 1
    rows = []
    for p, dd in files.items():
        rp = os.path.relpath(p, ROOT)
        if dd["fileclass"] != "prod": continue
        mine = [it for it in out if it["file"] == rp and it["cls"] == "prod"]
        ext = 0; srv = 0; tst = 0
        for it in mine:
            ext += sum(c for f2, c in perfile[it["name"]].items() if f2 != rp)
            srv += it["srv"] + it["srv_tests"]
            tst += it["test"]
        nl = dd["raw"].count("\n")
        rows.append((ext, srv, tst, nl, rp, len(mine)))
    rows.sort()
    for r in rows[:60]: print(r)

if os.environ.get("TOKSCAN"):
    toks = re.findall(r"^\| `([a-z0-9_]+)` \|", open(ROOT + "/docs/TELEMETRY_TOKENS.md").read(), re.M)
    prodtext = {}
    for p, d in files.items():
        prodtext[p] = d
    CONST_RE = re.compile(r'(?:const|static)\s+([A-Z_][A-Z0-9_]*)\s*:\s*&(?:\'static\s+)?str\s*=\s*"([a-z0-9_]+)"')
    constof = collections.defaultdict(list)  # tok -> [(file,line,constname)]
    litprod = collections.Counter(); littest = collections.Counter()
    for p, d in files.items():
        raw = d["raw"]; rl = raw.split("\n")
        for i, l in enumerate(rl, 1):
            cls = d["lineclass"][i] if i < len(d["lineclass"]) else d["fileclass"]
            if l.strip().startswith("//"): continue
            for t in re.findall(r'"([a-z0-9_]+)"', l):
                if cls == "prod": litprod[t] += 1
                else: littest[t] += 1
            for mm in CONST_RE.finditer(l):
                constof[mm.group(2)].append((os.path.relpath(p, ROOT), i, mm.group(1), cls))
    # usage count of const names in prod (masked, excluding def line)
    cn = set(c for v in constof.values() for (_, _, c, _) in v)
    cuse = collections.Counter(); cuse_t = collections.Counter()
    for f, i, cls, l in corpus_lines():
        for w in WORD.findall(l):
            if w in cn:
                if cls.startswith("prod"): cuse[(w)] += 1
                else: cuse_t[w] += 1
    res = []
    for t in toks:
        if litprod[t] == 0:
            res.append(("NOT_IN_PROD_SOURCE", t, littest[t], "")); continue
        cs = [c for c in constof.get(t, []) if c[3] == "prod"]
        if cs and litprod[t] == len(cs):
            # literal only appears as const defs; are the consts used?
            used = sum(cuse[c[2]] - 0 for c in cs)
            # subtract def occurrences (def line is in corpus too): each def contributes 1
            used -= len(cs)
            if used <= 0:
                res.append(("CONST_UNUSED", t, littest[t], ";".join("%s:%d %s" % c[:3] for c in cs)))
    for r in res: print(*r, sep="\t")

if os.environ.get("MODSCAN2"):
    perfile = collections.defaultdict(lambda: collections.Counter())
    for f, i, cls, l in corpus_lines():
        if not cls.startswith("prod"): continue
        for w in WORD.findall(l):
            if w in names and (f, i, w) not in defsite:
                perfile[w][f] += 1
    rows = []
    for p, dd in files.items():
        rp = os.path.relpath(p, ROOT)
        if dd["fileclass"] != "prod": continue
        mine = [it for it in out if it["file"] == rp and it["cls"] == "prod" and it["ndefs"] == 1]
        ext = sum(c for it in mine for f2, c in perfile[it["name"]].items() if f2 != rp)
        srv = sum(srv_src[it["name"]] for it in mine)
        prodlines = sum(1 for k in range(1, dd["raw"].count("\n") + 2) if dd["lineclass"][k] == "prod")
        rows.append((ext, srv, prodlines, rp, len(mine), [it["name"] for it in mine][:6]))
    rows.sort()
    for r in rows[:40]: print(r)
