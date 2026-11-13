import json,glob,os,sys,random,statistics as st
W=sys.argv[1]; R=[]
for f in sorted(glob.glob(os.path.join(W,'*.windows.json'))):
    for w in json.load(open(f)):
        c=w['counter_deltas']; g=w['gauges_start_end']
        def gav(k):
            v=g.get(k) or [None,None]; v=[x for x in v if x is not None]; return sum(v)/len(v) if v else 0
        hot=w.get('persist_reads_hot',{}).get('by_caller',{})
        R.append(dict(win=os.path.basename(f)[:14]+str(w['window']),cpu=w['process']['cpu_cores_avg'],
          links=gav('inbound_links')+gav('outbound_links'), inb=gav('inbound_links'), pool=gav('link_pool_links'),
          kps=sum(v for k,v in c.items() if k=='sweep_permits.key_plane_subject'),
          aq=hot.get('attestation_query',{}).get('bytes',0)/1e6,
          served=sum(v for k,v in c.items() if k.startswith('replication_envelopes_served_total.')),
          app=sum(v for k,v in c.items() if k.startswith('replication_applied_total.')),
          churn=c.get('event_handler_duration_seconds.link_established.count',0)+c.get('event_handler_duration_seconds.link_closed.count',0)+c.get('event_handler_duration_seconds.link_stale.count',0)))
print('n',len(R))
for r in R: print(f"{r['win']:18s} churn={r['churn']} cpu={r['cpu']:.2f} links={r['links']:.0f} inb={r['inb']:.0f} pool={r['pool']:.0f} kps={r['kps']} aqMB={r['aq']:.0f}")
def ols(X,y):
    k=len(X[0]);n=len(y)
    M=[[sum(X[i][a]*X[i][b] for i in range(n)) for b in range(k)]+[sum(X[i][a]*y[i] for i in range(n))] for a in range(k)]
    for i in range(k):
        p=max(range(i,k),key=lambda r:abs(M[r][i])); M[i],M[p]=M[p],M[i]
        if abs(M[i][i])<1e-12: return None
        for r in range(k):
            if r!=i:
                f=M[r][i]/M[i][i]; M[r]=[a-f*b for a,b in zip(M[r],M[i])]
    return [M[i][k]/M[i][i] for i in range(k)]
def corr(a,b):
    ma,mb=st.mean(a),st.mean(b); return sum((x-ma)*(y-mb) for x,y in zip(a,b))/((sum((x-ma)**2 for x in a)*sum((y-mb)**2 for y in b))**.5)
cpu=[r['cpu'] for r in R]
for t in ['links','churn','inb','pool','aq','kps','served','app']: print(f'r(cpu,{t})={corr(cpu,[r[t] for r in R]):+.2f}')
for terms in (['links'],['links','aq'],['links','churn'],['links','churn','aq'],['links','churn','aq','kps','served','app']):
    X=[[1]+[r[t] for t in terms] for r in R]; b=ols(X,cpu)
    pred=[sum(x*y for x,y in zip(b,xx)) for xx in X]; r2=1-sum((c-p)**2 for c,p in zip(cpu,pred))/sum((c-st.mean(cpu))**2 for c in cpu)
    random.seed(2); B=[]
    for _ in range(2000):
        idx=[random.randrange(len(R)) for _ in R]; bb=ols([X[i] for i in idx],[cpu[i] for i in idx])
        if bb: B.append(bb)
    print('cpu ~ 1 +',terms,'R2=%.2f'%r2)
    for j,nm in enumerate(['intercept']+terms):
        v=sorted(x[j] for x in B); print(f'   {nm:9s} {b[j]:+.4g} [{v[int(.05*len(v))]:+.4g}, {v[int(.95*len(v))]:+.4g}]')
