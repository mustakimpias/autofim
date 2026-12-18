"""Run from the project with python analysis/handover.py. Needs matplotlib and numpy."""
from pathlib import Path
import csv,sys
import matplotlib as mpl
mpl.use('Agg')
import matplotlib.pyplot as plt
import numpy as np
from matplotlib.patches import Rectangle
root=Path(sys.argv[1]) if len(sys.argv)>1 else Path(__file__).resolve().parents[1]
base=root/'datasets/fim_handover_r2/measured-derived'
out=root/'figures'
def read(f):
 with (base/(f+'.csv')).open(encoding='utf-8-sig',newline='') as h:return list(csv.DictReader(h))
ops=read('operations')
assert len(ops)==len(set(r['path'] for r in ops))==4212 and len(read('receipts'))==4380
times={r['path']:float(r['synced_ms']) for r in read('local-timing')}
import plotstyle as ps
ps.apply()
blue,red,green=ps.NAVY,ps.ORANGE,ps.OURS
def save(f,n):
 f.savefig(out/('handover_'+n+'.pdf'),metadata={'CreationDate':None})
 plt.close(f)
f,axs=plt.subplots(1,3,figsize=(7,2.28))
f.subplots_adjust(left=.076,right=.983,bottom=.24,top=.73,wspace=.18)
arms=['native','audit','journal']
for i,t in enumerate(['retained','admitted','withdrawn']):
 a=axs[i]
 for ar,c,m,ls in zip(arms,[blue,red,green],['o','s','^'],['-','--',':']):
  rows=[r for r in ops if r['arm']==ar and r['target']==t]
  rates=[]
  for j in range(13):
   b=[r for r in rows if int(r['tick'])==j]
   assert len(b)==36
   rates.append(sum(int(r['any_manager_record' if i==2 else 'hit_60s']) for r in b)/.36)
  print(t,ar,np.round(rates,1))
  a.plot([.05]+list(np.arange(.5,12)),rates,color=c,marker=m,ls=ls,lw=1.2,ms={'native':5,'audit':4,'journal':3}[ar],mfc='none' if ar!='journal' else c,label={'native':'Native','audit':'+ Linux Audit','journal':'+ Journal'}[ar])
 a.set(xticks=[0,3,6,9,12],yticks=[0,50,100],ylim=(-6,106),xlim=(-.45,12.2))
 if i:a.set_yticklabels([])
 a.grid(axis='y')
 a.set_title(['(a) Retained','(b) Admitted','(c) Withdrawn'][i],fontsize=9)
axs[0].set_ylabel('Matched (%)')
f.text(.53,.036,'Round start after authorization (s)',ha='center')
f.legend(*axs[0].get_legend_handles_labels(),loc='upper center',frameon=True,ncol=3)
save(f,'rounds')
f,axs=plt.subplots(1,2,figsize=(7,2.36))
f.subplots_adjust(left=.095,right=.975,bottom=.24,top=.73,wspace=.17)
for i,ver in enumerate(['4.14.1','4.14.11']):
 a=axs[i]
 for ar,c,ls in zip(arms,[blue,red,green],['-','--',':']):
  rows=[r for r in ops if r['version']==ver and r['arm']==ar and r['target']!='withdrawn']
  d=sorted(float(r['first_delay_ms'])/1000 for r in rows if int(r['hit_60s']))
  sole=[r for r in rows if r['all_exact_sources'] in ('linux_audit','inotify_journal')]
  print(ver,ar,len(d),sum(int(r['hit_3s']) for r in rows),len(sole),sum(int(r['hit_3s']) for r in sole),max(d))
  assert len(rows)==468
  a.step([0]+d+[7],np.r_[0,np.arange(1,len(d)+1),len(d)]/4.68,where='post',lw=(2 if ar=='audit' else 1.25),ls=ls,color=c,label={'native':'Native','audit':'+ Linux Audit','journal':'+ Journal'}[ar])
 a.axvline(3,color=ps.REF_LINE,lw=.8,ls='-.')
 a.set(xlim=(-.12,7),xticks=range(0,8),yticks=range(0,101,25),ylim=(-3,105))
 a.grid(axis='y')
 a.set_title(['(a) ','(b) '][i]+'Wazuh '+ver,fontsize=9)
axs[0].set_ylabel('Required actions (%)')
f.text(.53,.036,'Time from operation to first manager receipt (s)',ha='center')
f.legend(*axs[0].get_legend_handles_labels(),loc='upper center',frameon=True,ncol=3)
save(f,'receipt')
for ar in arms[1:]:
 sole=[r for r in ops if r['arm']==ar and r['all_exact_sources'] in ('linux_audit','inotify_journal')]
 print(ar,len(sole),np.percentile([times[r['path']] for r in sole],[50,95,100]),np.percentile([float(r['first_delay_ms']) for r in sole],[0,50,95]))
 print([np.median([float(r[k]) for r in read('resources') if r['arm']==ar]) for k in ['adapter_cpu_s','adapter_peak_kib','window_s']])
f=plt.figure(figsize=(3.36,1.67))
a=f.add_axes([0,0,1,1]);a.set(xlim=(0,100),ylim=(0,48));a.axis('off')
for x,s in [(26,'Decision'),(53,'Stop'),(79,'Ready')]:
 a.plot([x,x],[8,40],ls=':',lw=.8,c='#526876')
 a.text(x,43,s,ha='center',fontsize=8)
for y,s,l,h in [(34,'Keep',53,79),(23,'Add',26,79),(12,'Drop',26,53)]:
 a.text(21,y,s,ha='right',va='center')
 a.add_patch(Rectangle((l,y-3.6),h-l,7.2,fc='#fbe0dc',ec=ps.OURS,hatch='///',lw=.65))
 for x,u in ([(26,53),(79,97)] if y==34 else [(79,97)] if y==23 else []):
  a.add_patch(Rectangle((x,y-3.6),u-x,7.2,fc='#bee1d5',ec=ps.REF_LINE,lw=.7))
a.text(66,34,'gap',ha='center',va='center',bbox=dict(fc='white',ec='none',pad=.2))
a.text(53,23,'scope lag',ha='center',va='center',bbox=dict(fc='white',ec='none',pad=.2))
a.text(39.5,12,'excess',ha='center',va='center',bbox=dict(fc='white',ec='none',pad=.2))
a.annotate('',(97,4),(26,4),arrowprops=dict(arrowstyle='-|>',lw=1,color=blue));a.text(21,4,'Time',ha='right',va='center')
save(f,'example')


