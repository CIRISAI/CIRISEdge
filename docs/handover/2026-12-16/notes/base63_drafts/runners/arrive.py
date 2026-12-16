import sqlite3,os,shutil,glob
D='<scratch>/base63/stores'
R=os.path.expanduser('~/.cache/h072-files')
for run in ['old1','new1','new2','new3','new4','new5','roll1']+[os.path.basename(x) for x in sorted(glob.glob(R+'/alone-*')) if os.path.isdir(x)]:
  for who in ('bob','phone'):
    s=f'{R}/{run}/{who}/home/data/ciris_engine.db'
    if not os.path.exists(s): continue
    for e in ('','-wal'):
        t=f'{D}/{run}-{who}.db{e}'
        if os.path.exists(t): os.remove(t)
        if os.path.exists(s+e): shutil.copy(s+e,t)
    c=sqlite3.connect(f'{D}/{run}-{who}.db')
    cols=[r[1] for r in c.execute('pragma table_info(ceg_statements)')]
    if 'cols' not in globals(): pass
    fh='first_held_us' if 'first_held_us' in cols else 'admitted_us'
    fams=[r[0] for r in c.execute('select distinct family from ceg_statements')]
    rows=list(c.execute(f"select family,hex(row_id),hex(kid),asserted_at_ms,{fh},length(bytes) from ceg_statements where family like '%custody%' or family like '%file%' or family like '%manifest%' or family like 'content%' order by {fh}"))
    t0=None
    print('==',run,who,fh)
    for f,r,k,a,h,l in rows:
        if t0 is None: t0=a
        import datetime
        print('  ',f[:28].ljust(28),r[:8],'kid',k[:6],'signed',datetime.datetime.utcfromtimestamp(a/1000).strftime('%H:%M:%S.%f')[:-3],'held',datetime.datetime.utcfromtimestamp(h/1e6).strftime('%H:%M:%S.%f')[:-3] if h else None,l)
