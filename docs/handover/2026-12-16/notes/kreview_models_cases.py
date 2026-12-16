import importlib.util,sys
p='<scratch>/pagereview/final/models/persons_devices.py'
s=importlib.util.spec_from_file_location('pd',p); m=importlib.util.module_from_spec(s); sys.modules['pd']=m; s.loader.exec_module(m)
R,G,B,C3,add,evict,act,one_day,V,rowset=m.R,m.G,m.B,m.C3,m.add,m.evict,m.act,m.one_day,m.V,m.rowset
def ros(n,rs,A=()): W=rowset(*rs); print('roster',n,'->',''.join(sorted(V(W,W,A).roster('P'))))
def a(n,rs,A=()): W=rowset(*rs); print('act   ',n,'->',V(W,W,A).act('X'))
ros('1 yes and no by b, neither names the other',[G,B,evict(),R('Yb','yes','b',on='E'),R('N','no','b',on='E')])
ros('1b the no names the yes',[G,B,evict(),R('Yb','yes','b',on='E'),R('N','no','b',on='E',refs=frozenset({'Yb'}))])
a('2 revocation of b signed by a, b acts later',[G,B,R('V','rev','a',key='b',t=3),act()])
a('2s revocation of b signed by a stranger z',[G,B,R('V','rev','z',key='b',t=3),act()])
Q=[R("GQ","gen","q","Q","q"),R("BQ","bind","q","Q","b",head="GQ",co=frozenset({"b"}))]
a('11a on two lists, names only the key itself',[G,B]+Q+[act(who='b')])
a('11b had its own identity, signs under it',[G,B,R('Gb','gen','b','b','b'),act(who='b')])
ros('5 two majority additions, neither acked',[G,B,C3,add('D','a','d','C','b'),add('F','b','f','C','c')])
ros('5 both acked',[G,B,C3,add('D','a','d','C','b'),add('F','b','f','C','c')],('D','F'))
# 4: honest times. B asks, waits, lands (2..4), then posts (5). A holds only the post, asks, waits citing it, lands (6..8).
E=R('E','evict','a',key='b',head='B',t=6); F=R('F','evict','b',key='a',head='B',t=2)
XA=R('XA','act','a',t=1); XB=R('XB','act','b',t=5)
rs=[G,B,XA,XB,E,F,R('hF','held','b',on='F',cite='XA',t=3),R('lF','land','b',on='F',held='hF',t=4),R('hE','held','a',on='E',cite='XB',t=7),R('lE','land','a',on='E',held='hE',t=8)]
ros('4 both ask, B first, A saw only B\'s later post (honest times)',rs)
rs0=[m.dataclass and x if x.kind not in('held','land') else R(x.id,x.kind,x.by,on=x.on,held=x.held,cite=x.cite) for x in rs]
rs0[4]=R('E','evict','a',key='b',head='B',t=0); rs0[5]=R('F','evict','b',key='a',head='B',t=0)
ros('4 the same with no times on requests and landings',rs0)
T=add('T','a','t','B')
ros('6 thief adds t, owner objects, thief withdraws the objection',[G,B,T]+one_day('T','a')+[R('N','no','b',on='T'),R('W','wd','a',on='N')])
