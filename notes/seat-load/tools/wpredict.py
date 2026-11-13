import json,glob,os,sys,random,statistics as st
sys.path.insert(0,os.path.dirname(__file__))
W=sys.argv[1]; R=[]
for f in sorted(glob.glob(os.path.join(W,'*.windows.json'))):
    for w in json.load(open(f)):
        c=w['counter_deltas']; g=w['gauges_start_end']
        def gav(k):
            v=[x for x in (g.get(k) or []) if x is not None]; return sum(v)/len(v) if v else 0
        hot=w.get('persist_reads_hot',{}).get('by_caller',{})
        R.append(dict(cpu=w['process']['cpu_cores_avg'],links=gav('inbound_links')+gav('outbound_links'),
          churn=sum(c.get(k,0) for k in ['event_handler_duration_seconds.link_established.count','event_handler_duration_seconds.link_closed.count','event_handler_duration_seconds.link_stale.count']),
          aq=hot.get('attestation_query',{}).get('bytes',0)/1e6, win=f))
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
def run(rows,label):
    X=[[1,r['links'],r['churn'],r['aq']] for r in rows]; y=[r['cpu'] for r in rows]
    b=ols(X,y); aqmed=st.median(r['aq'] for r in rows)
    print(f"{label}: n={len(rows)} links observed {min(r['links'] for r in rows):.0f}-{max(r['links'] for r in rows):.0f}, churn {min(r['churn'] for r in rows)}-{max(r['churn'] for r in rows)}, median aq {aqmed:.0f} MB")
    random.seed(3); B=[]
    for _ in range(4000):
        idx=[random.randrange(len(rows)) for _ in rows]; bb=ols([X[i] for i in idx],[y[i] for i in idx])
        if bb: B.append(bb)
    for links in (60,100):
        for churn in (1,20):
            pt=b[0]+b[1]*links+b[2]*churn+b[3]*aqmed
            v=sorted(x[0]+x[1]*links+x[2]*churn+x[3]*aqmed for x in B)
            print(f"   links={links} churn={churn}/min: {pt:.2f} cores  90% [{v[int(.05*len(v))]:.2f}, {v[int(.95*len(v))]:.2f}]")
run(R,'all windows')
run([r for r in R if not ('cold' in r['win'] and r['churn']>100)],'without the two boot windows')
