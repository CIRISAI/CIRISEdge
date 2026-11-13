import subprocess,sys,random,statistics as st
W=sys.argv[1]
out=subprocess.run([sys.executable,'-I',__file__.replace('wreg.py','wtable.py'),W],capture_output=True,text=True).stdout.split('\n')
h=out[0].split('\t'); R=[dict(zip(h,l.split('\t'))) for l in out[1:] if l and not l.startswith(('corr',' ','OLS')) and '\t' in l]
R=[{k:(float(v) if k!='win' else v) for k,v in r.items()} for r in R]
print('n =',len(R))
def ols(X,y):
    k=len(X[0]); n=len(y)
    A=[[sum(X[i][a]*X[i][b] for i in range(n)) for b in range(k)] for a in range(k)]
    v=[sum(X[i][a]*y[i] for i in range(n)) for a in range(k)]
    M=[A[i][:]+[v[i]] for i in range(k)]
    for i in range(k):
        p=max(range(i,k),key=lambda r:abs(M[r][i])); M[i],M[p]=M[p],M[i]
        if abs(M[i][i])<1e-12: return None
        for r in range(k):
            if r!=i:
                f=M[r][i]/M[i][i]; M[r]=[a-f*b for a,b in zip(M[r],M[i])]
    return [M[i][k]/M[i][i] for i in range(k)]
cpu=[r['cpu'] for r in R]
def corr(a,b):
    ma,mb=st.mean(a),st.mean(b); return sum((x-ma)*(y-mb) for x,y in zip(a,b))/((sum((x-ma)**2 for x in a)*sum((y-mb)**2 for y in b))**.5)
for t in ['aqMB','kps','app','served','lasMB','links']:
    print(f'r(cpu,{t}) = {corr(cpu,[r[t] for r in R]):+.2f}')
terms=['kps','app','aqMB','served']
X=[[1]+[r[t] for t in terms] for r in R]; b=ols(X,cpu)
pred=[sum(bi*xi for bi,xi in zip(b,x)) for x in X]
r2=1-sum((c-p)**2 for c,p in zip(cpu,pred))/sum((c-st.mean(cpu))**2 for c in cpu)
print('OLS cpu ~ 1 +',terms); print('  coef',[f'{x:.3g}' for x in b],'R2 %.2f'%r2)
random.seed(1); boots=[]
for _ in range(2000):
    idx=[random.randrange(len(R)) for _ in R]
    bb=ols([X[i] for i in idx],[cpu[i] for i in idx])
    if bb: boots.append(bb)
for j,name in enumerate(['intercept']+terms):
    v=sorted(x[j] for x in boots); lo,hi=v[int(.05*len(v))],v[int(.95*len(v))]
    print(f'  {name:10s} {b[j]:+.4g}   90% bootstrap [{lo:+.4g}, {hi:+.4g}]   sign-stable={ (lo>0)==(hi>0) }')
# per-unit translations
print('  per 1000 kps reads: %+.2f cores; per 100 MB aq: %+.2f; per 10 applied: %+.2f; per 1000 served: %+.2f'%(b[1]*1000,b[3]*100,b[2]*10,b[4]*1000))
