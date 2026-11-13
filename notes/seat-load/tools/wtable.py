import json,sys,glob,os,statistics as st
W=sys.argv[1]
rows=[]
for f in sorted(glob.glob(os.path.join(W,'*.windows.json'))):
    for w in json.load(open(f)):
        c=w['counter_deltas']; g=lambda p: sum(v for k,v in c.items() if k.startswith(p+'.') and isinstance(v,(int,float)) and not k.endswith('.sum'))
        hot=w.get('persist_reads_hot',{}).get('by_caller',{}) if isinstance(w.get('persist_reads_hot'),dict) else {}
        aq=hot.get('attestation_query',{}); las=hot.get('list_attestations_since',{})
        perm={k.split('.',1)[1]:v for k,v in c.items() if k.startswith('sweep_permits.')}
        r=dict(win=f"{w['label'][:4]}{w['window']}", cpu=w['process']['cpu_cores_avg'], rss=w['process']['rss_kb_end']//1024,
          served=g('replication_envelopes_served_total'), dup=g('replication_duplicate_total'), app=g('replication_applied_total'),
          ref=g('apply_refusals_by_kind'), rstart=sum(v for k,v in c.items() if k.startswith('responder_rounds_total.') and k.endswith(':started')),
          perm=sum(perm.values()), kps=perm.get('key_plane_subject',0), advp=perm.get('advertise_page',0), advr=perm.get('advertise_required',0),
          aqMB=round(aq.get('bytes',0)/1e6), aqc=aq.get('calls',0), lasMB=round(las.get('bytes',0)/1e6),
          links=c.get('event_handler_duration_seconds.link_established.count',0), newp=w.get('log_counts',{}).get('new_peer_stage1',0))
        rows.append(r)
keys=list(rows[0].keys())
print('\t'.join(keys))
for r in rows: print('\t'.join(str(r[k]) for k in keys))
def corr(a,b):
    ma,mb=st.mean(a),st.mean(b); sa=sum((x-ma)**2 for x in a)**.5; sb=sum((y-mb)**2 for y in b)**.5
    return 0 if sa==0 or sb==0 else sum((x-ma)*(y-mb) for x,y in zip(a,b))/(sa*sb)
cpu=[r['cpu'] for r in rows]
print('\ncorrelation with cpu (n=%d):'%len(rows))
for k in keys[2:]:
    print(f"  {k:8s} r={corr(cpu,[r[k] for r in rows]):+.2f}")
# simple OLS cpu ~ a + b*perm + c*aqMB
import itertools
def ols(X,y):
    n=len(y); k=len(X[0])
    XtX=[[sum(X[i][a]*X[i][b] for i in range(n)) for b in range(k)] for a in range(k)]
    Xty=[sum(X[i][a]*y[i] for i in range(n)) for a in range(k)]
    # gaussian elim
    M=[row[:]+[v] for row,v in zip(XtX,Xty)]
    for i in range(k):
        p=max(range(i,k),key=lambda r:abs(M[r][i])); M[i],M[p]=M[p],M[i]
        for r in range(k):
            if r!=i:
                f=M[r][i]/M[i][i]; M[r]=[a-f*b for a,b in zip(M[r],M[i])]
    return [M[i][k]/M[i][i] for i in range(k)]
for terms in (['perm'],['kps','served'],['kps','aqMB'],['kps','served','dup'],['kps','aqMB','lasMB']):
    X=[[1]+[r[t] for t in terms] for r in rows]; b=ols(X,cpu)
    pred=[sum(bi*xi for bi,xi in zip(b,x)) for x in X]; res=[c-p for c,p in zip(cpu,pred)]
    r2=1-sum(e*e for e in res)/sum((c-st.mean(cpu))**2 for c in cpu)
    print('OLS cpu ~',terms,'coef',[round(x,6) for x in b],'R2',round(r2,2))
