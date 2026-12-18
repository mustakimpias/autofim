"""Independent derived join and primary outcome check. Run in R3 data root with python audit_result.py."""
from pathlib import Path
from collections import Counter,defaultdict
import csv,statistics,math
root=Path(__file__).parent/'results'
def read(name):
 with (root/(name+'.csv')).open(newline='',encoding='utf8') as f:return list(csv.DictReader(f))
ops=read('operations');rc=read('receipts')
assert len(ops)==len(set(x['path'] for x in ops))==1344
events=defaultdict(list)
for e in rc:events[e['path'],e['source']].append(e)
assert not sum(int(e['digest_disagreement']) for e in rc)
assert len(read('controls'))==78 and all(x['seen']=='1' for x in read('controls'))
summary=Counter()
for x in ops:
 t=int(x['op_time_ns'])
 times={}
 for s in ('native','direct','local','replay'):
  g=events[x['path'],s]
  matches=[int(e['receipt_ns']) for e in g if x['action']=='path' or e['action']==x['action']]
  assert len(g)==int(x[s+'_all']) and len(matches)==int(x[s+'_matches'])
  first=min(matches,default=0)
  assert first==int(x[s+'_ns'] or 0)
  adjust=0 if s=='local' else (int(x['offset_lo'])+int(x['offset_hi']))/2
  times[s]=(first-t+adjust)/1e6 if first else math.inf
  assert times[s]==float(x[s+'_ms'] or 'inf')
 if x['work']=='core' and x['target'] in ['retained','admitted']:
  for route in ('direct','replay'):
   summary[x['arm'],route]+=int(min(times[route],times['native'])<=3000)
 if x['work']=='release' and x['target'] in ['retained','admitted']:
  assert math.isfinite(times['native']) and math.isinf(times['direct']) and math.isinf(times['replay'])
 if x['target']=='prohibited':assert all(math.isinf(v) for v in times.values())
assert summary=={('audit','direct'):234,('audit','replay'):171,('journal','direct'):234,('journal','replay'):177}
print('All',len(ops),'operations and',len(rc),'linked occurrences verified',summary)

