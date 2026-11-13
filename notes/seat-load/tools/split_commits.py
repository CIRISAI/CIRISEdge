"""Split one -U0 diff into per-step trees on top of a base; prints a cumulative patch per step.
usage: split_commits.py DIFF PLAN.json OUTDIR
Writes OUTDIR/<k>-<name>.diff = cumulative patch (base -> after step k), hunks in original order.
PLAN: {"steps":[names...], "hunks": {"<n>": step | [[null, step0], [marker, step1], ...]}}
"""
import json, re, sys, os
diff, planp, outdir = sys.argv[1:4]
plan = json.load(open(planp))
files = []  # [header_lines, [hunks]]
for line in open(diff):
    if line.startswith('diff --git'):
        files.append([[line], []])
    elif line.startswith('@@'):
        files[-1][1].append([line, []])
    elif files and not files[-1][1]:
        files[-1][0].append(line)
    else:
        files[-1][1][-1][1].append(line)
pieces = []  # (order, step, file_idx, header, lines)
n = 0
for fi, (fh, hs) in enumerate(files):
    for hdr, lines in hs:
        n += 1
        spec = plan['hunks'].get(str(n))
        if spec is None:
            sys.exit(f'hunk {n} unassigned: {hdr.strip()} {lines[:2]}')
        if isinstance(spec, str):
            pieces.append(((n, 0), spec, fi, hdr, lines)); continue
        m = re.match(r'@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)', hdr)
        old_start, old_len, tail = int(m.group(1)), int(m.group(2) or 1), m.group(5)
        assert old_len == 0, f'hunk {n}: split needs pure addition'
        marks = [x for x in spec[1:]]
        step = spec[0][1]; cur = []; groups = []
        for l in lines:
            if marks and l[1:].strip().startswith(marks[0][0]):
                groups.append((step, cur)); step = marks[0][1]; cur = []; marks.pop(0)
            cur.append(l)
        groups.append((step, cur))
        assert not marks, f'hunk {n}: markers not found {marks}'
        for si, (st, ls) in enumerate(groups):
            if ls:
                pieces.append(((n, si), st, fi, f'@@ -{old_start},0 +{old_start + 1},{len(ls)} @@{tail}\n', ls))
print('hunks', n)
steps = plan['steps']
unknown = {p[1] for p in pieces} - set(steps)
assert not unknown, unknown
os.makedirs(outdir, exist_ok=True)
for k, s in enumerate(steps):
    keep = [p for p in pieces if steps.index(p[1]) <= k]
    keep.sort(key=lambda p: p[0])
    with open(os.path.join(outdir, f'{k}-{s}.diff'), 'w') as out:
        last = None
        merged = []  # merge the kept sub-pieces of one split hunk into one hunk
        for order, st, fi, hdr, ls in keep:
            if merged and merged[-1][0][0] == order[0] and order[1] > 0:
                merged[-1][3].extend(ls)
            else:
                merged.append([order, fi, hdr, list(ls)])
        delta = 0
        for order, fi, hdr, ls in merged:
            if fi != last:
                out.writelines(files[fi][0]); last = fi; delta = 0
            m = re.match(r'@@ -(\d+)(?:,(\d+))? \+\d+(?:,\d+)? @@(.*)', hdr)
            a, k, tail = int(m.group(1)), int(m.group(2) if m.group(2) is not None else 1), m.group(3)
            n_add = sum(1 for l in ls if l.startswith('+'))
            n_del = sum(1 for l in ls if l.startswith('-'))
            assert n_del == k, (hdr, n_del, k)
            b = a + delta + (1 if k == 0 else 0)
            out.write(f'@@ -{a},{k} +{b},{n_add} @@{tail}\n'); out.writelines(ls)
            delta += n_add - k
    print(s, sum(1 for p in pieces if p[1] == s), 'pieces')
