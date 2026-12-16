import importlib.util,sys
p='<scratch>/pagereview/final/models/persons_devices.py'
s=importlib.util.spec_from_file_location('pd',p); m=importlib.util.module_from_spec(s); sys.modules['pd']=m; s.loader.exec_module(m)
R,G,B,V,rowset=m.R,m.G,m.B,m.V,m.rowset
rs=[G,B,R('E','evict','a',key='b',head='B',t=2),R('XA','act','a',t=3),R('F','evict','b',key='a',head='B',t=4),
 R('hF','held','b',on='F',cite='XA',t=5),R('lF','land','b',on='F',held='hF',t=6),
 R('hE','held','a',on='E',cite='lF',t=7),R('lE','land','a',on='E',held='hE',t=8)]
W=rowset(*rs); v=V(W,W); print('list:',sorted(v.roster('P')),'A removes B stands:',v.stands('lE'),'B removes A stands:',v.stands('lF'))
