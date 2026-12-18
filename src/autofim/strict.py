"""Checked planner for canonical, homogeneous full-reach snapshots."""
from .roots import minimal_roots,subtree_weights,budgeted_cover,Entry
from .paths import is_ancestor_or_self as anc
class Refused(ValueError):pass
def strict_plan(req,static,scopes,blocked,cap,dirs,generation,current):
    deny=tuple(blocked)
    def check(ok,msg):
        if not ok:raise Refused(msg)
    check(generation==current,'stale generation')
    check(type(cap) is int and cap>0,'invalid cap')
    check(len({e.attrs for e in req})<=1,'mixed attributes')
    def legal(k):
        return not any(anc(k,x) or anc(x,k) for x in deny)
    check(all(legal(e.key) for e in static),'static conflict')
    check(all(legal(e.key) for e in req),'request conflict')
    check(all(any(anc(s,e.key) for s in scopes) for e in req),'scope')
    check(all(e.key in dirs for e in req),'stale target')
    for e in [*static,*req]:
        check(all(len(k)-len(e.key)<=e.recursion for k in dirs if anc(e.key,k)),'insufficient reach')
    roots=minimal_roots(req,static)
    if len(roots)<=cap:return roots
    t=[e.key for e in roots]
    sol=budgeted_cover(t,subtree_weights(dirs,t),cap,scopes,prohibited=deny)
    check(sol.feasible,'infeasible cap')
    check(all(legal(k) and any(anc(s,k) for s in scopes) for k in sol.roots),'unsafe merge')
    check(all(any(anc(k,v) for k in sol.roots) for v in t),'missing target')
    out=[Entry(k,roots[0].attrs) for k in sol.roots]
    check(all(len(v)-len(e.key)<=e.recursion for e in out for v in dirs if anc(e.key,v)),'merged reach')
    return out

