from pathlib import Path
import os,sys,time,pytest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
from autofim.agent import MockAgent
from autofim.paths import from_key
from autofim.daemon import AutoFIM
from autofim.policy import Policy
from autofim.confxml import Reconfigurator,START,END
from autofim.strict import Refused
from autofim.bridge import Bridge
from autofim.discovery import FsEvent
def fixture(tmp_path,case):
    base=tmp_path/'scope'
    paths=[base/n for n in ('keep/a','keep/b','new','private')]
    for x in paths:x.mkdir(parents=True)
    data=dict(scopes=[str(base)],budget=1 if case=='cap' else 2,
              prohibited=[str(paths[-1])],rules=[dict(include=str(x)) for x in paths[:3]])
    if case=='nested':data['prohibited'].append(str(paths[0]/'secret'))
    if case=='mixed':data['rules'][0]['attrs']={'report_changes':'yes'}
    if case=='exclude':data['exclude']=['**/hidden']
    f=tmp_path/'conf'
    static={'static':str(base),'wild':str(base/'*')}.get(case)
    extra=f'<directories>{static}</directories>' if static else ''
    f.write_text('<ossec_config>\n<syscheck>\n'+extra+'\n'+START+'\n'+END+'\n</syscheck>\n</ossec_config>')
    rc=Reconfigurator(str(f),str(tmp_path/'state'),agent=MockAgent())
    af=AutoFIM(Policy.from_dict(data),rc,mode='poll')
    af.reconcile()
    if case=='stale':af.policy_path=str(tmp_path/'missing')
    return af,f,paths
@pytest.mark.parametrize('case',['static','wild','cap','nested','mixed','exclude','stale'])
def test_refusal(tmp_path,case):
    af,f,_=fixture(tmp_path,case)
    before=f.read_bytes()
    with pytest.raises(Refused):af.apply()
    assert f.read_bytes()==before and af.n_restarts==0
def test_merge(tmp_path):
    af,f,paths=fixture(tmp_path,'valid')
    af.apply()
    assert {os.path.normcase(str(x)) for x in [paths[0].parent,paths[2]]}=={os.path.normcase(from_key(e.key)) for e in af.applied}
    assert 'private' not in f.read_text()
def test_filter(tmp_path):
    af,f,paths=fixture(tmp_path,'valid')
    af.bridge=Bridge(None)
    af.bridge.add_pending(str(paths[3]))
    af._handle(FsEvent('created',False,str(paths[3]/'test'),None,time.time()))
    assert af.bridge.count==0


