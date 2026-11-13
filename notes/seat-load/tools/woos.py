import json,glob,os,sys,random
W=sys.argv[1]; HOLD=sys.argv[2]
def load(f):
    out=[]
    for w in json.load(open(f)):
        c=w['counter_deltas']; g=w['gauges_start_end']
        def gav(k):
            v=[x for x in (g.get(k) or []) if x is not None]; return sum(v)/len(v) if v else 0
        hot=w.get('persist_reads_hot',{}).get('by_caller',{})
        out.append(dict(win=w['window'],cpu=w['process']['cpu_cores_avg'],links=gav('inbound_links')+gav('outbound_links'),
          churn=sum(c.get(k,0) for k in ['event_handler_duration_seconds.link_established.count','event_handler_duration_seconds.link_closed.count','event_handler_duration_seconds.link_stale.count']),
          aq=hot.get('attestation_query',{}).get('bytes',0)/1e6))
    return out
train=[r for f in sorted(glob.glob(os.path.join(W,'*.windows.json'))) if os.path.basename(f)!=HOLD for r in load(f)]
test=load(os.path.join(W,HOLD))
def ols(X,y):
    k=len(X[0]);n=len(y)
    M=[[sum(X[i][a]*X[i][b] for i in range(n)) for b in range(k)]+[sum(X[i][a]*y[i] for i in range(n))] for a in range(k)]
    for i in range(k):
        p=max(range(i,k),key=lambda r:abs(M[r][i])); M[i],M[p]=M[p],M[i]
        if abs(M[i][i])<1e-12: return None
        for r in range(k):
            if r!=i: f=M[r][i]/M[i][i]; M[r]=[a-f*b for a,b in zip(M[r],M[i])]
    return [M[i][k]/M[i][i] for i in range(k)]
X=[[1,r['links'],r['churn'],r['aq']] for r in train]; y=[r['cpu'] for r in train]
b=ols(X,y); n=len(train)
res=[yy-sum(bb*xx for bb,xx in zip(b,x)) for x,yy in zip(X,y)]
random.seed(4); B=[]
for _ in range(4000):
    idx=[random.randrange(n) for _ in range(n)]; bb=ols([X[i] for i in idx],[y[i] for i in idx])
    if bb: B.append(bb)
print('train n',n,'coef',[round(v,5) for v in b])
for r in test:
    x=[1,r['links'],r['churn'],r['aq']]; pt=sum(bb*xx for bb,xx in zip(b,x))
    # prediction interval: bootstrap coef + resampled residual
    sims=sorted(sum(bb*xx for bb,xx in zip(B[i],x))+random.choice(res) for i in range(len(B)))
    ci=sorted(sum(bb*xx for bb,xx in zip(Bi,x)) for Bi in B)
    lo,hi=sims[int(.05*len(sims))],sims[int(.95*len(sims))]
    print(f"w{r['win']}: links={r['links']:.0f} churn={r['churn']} aq={r['aq']:.0f}MB  predicted {pt:.2f} (mean 90% [{ci[int(.05*len(ci))]:.2f},{ci[int(.95*len(ci))]:.2f}], window 90% [{lo:.2f},{hi:.2f}])  observed {r['cpu']:.2f}  inside={lo<=r['cpu']<=hi}")
