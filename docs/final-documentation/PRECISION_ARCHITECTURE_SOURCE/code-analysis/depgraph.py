import ast, os, sys, json, collections
root = sys.argv[1]; app = os.path.join(root, 'backend', 'app')
def pkg_of(mod):
    parts = mod.split('.')
    if parts[0] != 'app': return None
    if len(parts) == 1: return 'app'
    p = parts[1]
    return p if os.path.isdir(os.path.join(app, p)) else 'app.' + p  # main.py, cli.py
edges = collections.defaultdict(lambda: collections.Counter()); evidence = collections.defaultdict(list)
lazy = collections.defaultdict(int); filecount = collections.Counter(); loc = collections.Counter()
for d, _, fs in os.walk(app):
    for f in fs:
        if not f.endswith('.py'): continue
        path = os.path.join(d, f); rel = os.path.relpath(path, os.path.join(root, 'backend'))
        mod = rel[:-3].replace(os.sep, '.').removesuffix('.__init__')
        src_pkg = pkg_of(mod); filecount[src_pkg] += 1
        text = open(path).read(); loc[src_pkg] += text.count('\n')
        tree = ast.parse(text)
        top_level = set(id(n) for n in tree.body)
        for node in ast.walk(tree):
            targets = []
            if isinstance(node, ast.ImportFrom):
                if node.level:  # relative
                    base = mod.split('.')
                    if not rel.endswith('__init__.py'): base = base[:-1]
                    base = base[:len(base) - (node.level - 1)] if node.level > 1 else base
                    m = '.'.join(base + ([node.module] if node.module else []))
                else: m = node.module or ''
                targets = [m]
            elif isinstance(node, ast.Import): targets = [a.name for a in node.names]
            for t in targets:
                tp = pkg_of(t) if t else None
                if tp and tp != src_pkg:
                    edges[src_pkg][tp] += 1
                    if len(evidence[(src_pkg, tp)]) < 3: evidence[(src_pkg, tp)].append(f'{os.path.relpath(path, root)}:{node.lineno}')
                    if id(node) not in top_level: lazy[(src_pkg, tp)] += 1
# Tarjan SCC
idx = {}; low = {}; st = []; on = set(); sccs = []; c = [0]
nodes = sorted(set(edges) | {t for s in edges for t in edges[s]} | set(filecount))
sys.setrecursionlimit(10000)
def sc(v):
    idx[v] = low[v] = c[0]; c[0] += 1; st.append(v); on.add(v)
    for w in edges.get(v, {}):
        if w not in idx: sc(w); low[v] = min(low[v], low[w])
        elif w in on: low[v] = min(low[v], idx[w])
    if low[v] == idx[v]:
        comp = []
        while True:
            w = st.pop(); on.discard(w); comp.append(w)
            if w == v: break
        sccs.append(comp)
for v in nodes:
    if v not in idx: sc(v)
print('PACKAGES (files, lines, fan-out, fan-in):')
fanin = collections.Counter(t for s in edges for t in edges[s])
for n in nodes: print(f'  {n:16} files={filecount[n]:3} lines={loc[n]:5} out={len(edges.get(n,{})):2} in={fanin[n]:2}')
print('\nCYCLES (strongly connected components > 1):')
for comp in sccs:
    if len(comp) > 1: print('  ', sorted(comp))
print('\nMUTUAL (2-cycles) with evidence; lazy = imports inside functions:')
for s in edges:
    for t in edges[s]:
        if s < t and s in edges.get(t, {}):
            print(f'  {s} <-> {t}: {edges[s][t]} / {edges[t][s]} imports; lazy {lazy[(s,t)]}/{lazy[(t,s)]}; e.g. {evidence[(s,t)][0]} | {evidence[(t,s)][0]}')
http = {'api', 'app.main'}; core = {'core', 'db'}
print('\nLAYER VIOLATIONS (non-http -> api/main; core/db -> domain):')
for s in edges:
    for t in edges[s]:
        if t in http and s not in http: print(f'  {s} -> {t}: {edges[s][t]}  {evidence[(s,t)]}')
        if s in core and t not in core and t != 'app': print(f'  {s} -> {t}: {edges[s][t]}  {evidence[(s,t)]}')
json.dump({s: dict(edges[s]) for s in edges}, open(sys.argv[2], 'w'), indent=1)
