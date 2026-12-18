"""Independent exhaustive oracle on a complete binary tree of depth three."""
from itertools import product
from pathlib import Path
from collections import Counter
import sys
sys.dont_write_bytecode=True
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
from autofim.roots import budgeted_cover,min_feasible_roots,subtree_weights
scope=('/', 'tree')
nodes=[scope+p for d in range(4) for p in product('01',repeat=d)]
leaves=nodes[-8:]
def mask(paths):
 return sum(1<<i for i,v in enumerate(nodes) if any(v[:len(x)]==x for x in paths))
sub=[mask([x]) for x in nodes]
# For each distinct union, keep the minimum number of entries over all 2^15 subsets.
unions={}
for n in range(1,1<<15):
 u=0
 for i,m in enumerate(sub):
  if n>>i&1:u|=m
 unions[u]=min(unions.get(u,16),n.bit_count())
counts=Counter()
for assignment in product(range(3),repeat=8):
 t=[v for v,l in zip(leaves,assignment) if l==1]
 if not t:continue
 x=[v for v,l in zip(leaves,assignment) if l==2]
 a,b=mask(t),mask(x)
 best=[float('inf')]*9
 for u,j in unions.items():
  if not u&b and u&a==a:
   best[j]=min(best[j],(u&~a).bit_count())
 k0,cert=min_feasible_roots(t,x,[scope])
 assert k0==next(j for j,c in enumerate(best) if c<float('inf'))
 assert len(cert)==k0 and mask(cert)&a==a and not mask(cert)&b
 weights=subtree_weights(nodes,t)
 for k in range(1,9):
  z=budgeted_cover(t,weights,k,[scope],prohibited=x)
  cost=min(best[:k+1])
  assert z.feasible==(cost<float('inf')),(assignment,k)
  if z.feasible:
   u=mask(z.roots)
   assert u&a==a and not u&b and len(z.roots)<=k and (u&~a).bit_count()==cost==z.cost
  counts[k,z.feasible]+=1
print('Checked',sum(counts.values()),'cases. Feasible by budget:',[counts[k,True] for k in range(1,9)])
assert sum(counts.values())==50440

