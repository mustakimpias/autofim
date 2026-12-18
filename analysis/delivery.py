"""Rebuild the R3 comparison from per-operation evidence with the paper's plot style."""
from pathlib import Path
import csv,sys
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import plotstyle as ps
import numpy as np
ps.apply()
p=Path(__file__).resolve().parents[1]
with (p/'datasets/fim_handover_r3/results/operations.csv').open(newline='') as f:r=list(csv.DictReader(f))
req=[x for x in r if x['target'] in ('retained','admitted')]
core=[x for x in req if x['work']=='core']
assert len(core)==468
fig,ax=plt.subplots(1,3,figsize=(7.04,2.55),gridspec_kw={'width_ratios':[1.15,1,1.1]})
fig.subplots_adjust(wspace=.40,bottom=.28,top=.81)
for a in ax:a.tick_params(labelsize=7)
def delay(x,s):return float(x[s+'_ms'] or 'inf')/1000
for s,color,label,line in [('direct',ps.OURS,'Direct','-'),('replay',ps.NAVY,'Replay','--')]:
 times=sorted(delay(x,s) for x in core)
 assert max(times)<7
 ax[0].step([0,*times,7],np.r_[0,np.arange(1,469),468]*100/468,where='post',c=color,label=label,lw=1.45,ls=line)
ax[0].axvline(3,color=ps.REF_LINE,ls=':',lw=1)
ax[0].set(xlim=(-.15,7),ylim=(-2,105),xticks=[0,1,3,5,7],xlabel='Time from action (s)',ylabel='Received (%)')
ax[0].legend(loc='lower right')
ax[0].set_title('(a) Same action, two routes',fontsize=7.6)
for s,color,dx,label in [('replay',ps.NAVY,-.19,'Native + replay'),('direct',ps.OURS,.19,'Native + direct')]:
 v=[sum(min(delay(x,s),delay(x,'native'))<=3 for x in core if x['arm']==a) for a in ('audit','journal')]
 bars=ax[1].bar(np.arange(2)+dx,v,width=.37,color=color,label=label)
 ps.label_bars(ax[1],bars,fontsize=6.6)
ax[1].set(xticks=[0,1],xticklabels=['Audit','Journal'],ylim=(0,400),yticks=[0,100,200,300])
ax[1].legend(loc='upper center',fontsize=6)
ax[1].set_title('(b) Within 3 s (of 234)',fontsize=7.6)
for s,color,dx,label in [('native',ps.NAVY,-.19,'Native'),('direct',ps.OURS,.19,'Direct')]:
 v=[sum(bool(x[s+'_ns']) for x in req if x['work']==k) for k in ('tenant','package','release')]
 b=ax[2].bar(np.arange(3)+dx,v,width=.37,color=color,label=label)
 ps.label_bars(ax[2],b,fontsize=6.5)
ax[2].set(xticks=range(3),xticklabels=['Tenant','Config','Rename'],ylim=(0,102),yticks=[0,20,40,60])
ax[2].legend(loc='upper center',fontsize=6)
ax[2].set_title('(c) Final paths (of 60)',fontsize=7.6)
fig.savefig(p/'figures/delivery.pdf',metadata={'CreationDate':None})


