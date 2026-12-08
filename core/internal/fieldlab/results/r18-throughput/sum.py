import json,sys,statistics as st
d=json.load(sys.stdin)
for c in d['cells']:
    print('##',c['name'],'|',c['unit'])
    for r in c['rows']:
        vals=[x.get('value') for x in r.get('runs',[]) if not x.get('failed') and x.get('value') is not None]
        if vals: print('   %-28s n=%d mean=%.4g min=%.4g max=%.4g'%(r['key'],len(vals),st.mean(vals),min(vals),max(vals)))
        else: print('   %-28s %s'%(r['key'],r.get('notRun') or 'no runs'))
