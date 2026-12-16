"""Narrow raw-pointer UAF proofs against real C++17 AST and oracle."""
from pathlib import Path
import pytest
from varyroot_v2.core.families import get_family
from varyroot_v2.core.sandbox import dump_ast_json
from varyroot_v2.stage_a.intake import load_seed
from varyroot_v2.stage_b.adjudicator import adjudicate
from varyroot_v2.stage_b.proofs import get_proof
from varyroot_v2.stage_c.packager import verify_holdout_dir

ROOT=Path(__file__).resolve().parents[1]
HOLDOUT=ROOT/'tests/fixtures/cpp_ptr_uaf_holdout'


def inspect(path, name):
    proof=get_proof('cpp_ptr_uaf')
    source=path.read_text()
    fn=proof._function(dump_ast_json(path,language='c++',std='c++17',target_function=name),name)
    sinks=[n for n in proof._walk(fn) if proof._sink(n)]
    return proof,source,fn,sinks


def test_registry_seed_and_holdout():
    profile=get_family('cpp_ptr_uaf')
    assert (profile.stem,profile.language,profile.std,profile.oracle)==('cppptruaf','c++','c++17','ubsan_asan')
    assert profile.probe_spec['source'].splitlines()[profile.probe_spec['sink_line']-1].strip()=='return raw->v;'
    assert profile.probe_spec['overlay_hook']=='customOwnerInvalidateCall'
    seed=load_seed(ROOT/'seeds/cpp_ptr_uaf_seed01')
    assert seed['after']==(ROOT/'seeds/cpp_ptr_uaf_seed01/after_fn.cpp').read_text()
    digest,manifest=verify_holdout_dir(HOLDOUT)
    assert len(digest)==64 and len(manifest['cases'])==8
    for case in manifest['cases']:
        path=HOLDOUT/case['source_relpath']
        proof,source,fn,sinks=inspect(path,case['target_function'])
        assert len(sinks)==1
        span=proof._span(sinks[0],source)
        assert case['target_sink_spans']==[{'begin':list(span[0]),'end':list(span[1])}]
        result=proof._static_proof(fn,sinks[0],source,'c++')
        assert (result!='outside_narrow_whitelist')==(case['expected']=='quiet')
        assert proof._axis(fn,result,sinks=sinks)==case['axis']


@pytest.mark.parametrize('body,expected',[
    ('if(flag){owner.reset();return -1;} return raw->v;', 'narrow_ast_ptruaf_early_return'),
    ('if(flag){owner.reset();} if(!owner){return -1;} return raw->v;', 'narrow_ast_ptruaf_early_return'),
    ('if(flag){owner.reset(new Obj{2});raw=owner.get();} return raw->v;', 'narrow_ast_ptruaf_rebind_raw'),
    ('if(flag){owner.reset(new Obj{2});}raw=owner.get();return raw->v;', 'narrow_ast_ptruaf_rebind_raw'),
    ('raw=owner.get();if(flag){owner.reset(new Obj{2});}return raw->v;', 'outside_narrow_whitelist'),
    ('auto *owned=owner.release();int v=raw->v;delete owned;return v;', 'narrow_ast_ptruaf_release_ownership'),
    ('Obj *owned=nullptr;if(flag){owned=owner.release();}int v=raw->v;delete owned;return v;', 'narrow_ast_ptruaf_release_ownership'),
    ('if(flag){owner.reset();return -1;}else{return raw->v;}', 'narrow_ast_ptruaf_exclusive_branch'),
    ('int ans=-1;if(flag){owner.reset();}else{ans=raw->v;}return ans;', 'narrow_ast_ptruaf_exclusive_branch'),
    ('for(int i=0;i<flag;i++){owner.reset();}return raw->v;', 'outside_narrow_whitelist'),
    ('if(flag){owner=std::make_unique<Obj>(Obj{2});}if(!owner){return -1;}return raw->v;', 'outside_narrow_whitelist'),
    ('if(flag){owner.reset();raw=owner.get();}return raw->v;', 'outside_narrow_whitelist'),
    ('auto *owned=owner.release();delete owned;return raw->v;', 'outside_narrow_whitelist'),
    ('if(flag){owner.reset();}touch(owner);if(!owner){return -1;}return raw->v;', 'outside_narrow_whitelist'),
])
def test_narrow_shapes(tmp_path,body,expected):
    path=tmp_path/'sample.cpp'
    path.write_text('#include <memory>\nstruct Obj { int v; };\n'
                    'static void touch(std::unique_ptr<Obj>& x){(void)x;}\n'
                    'int eval(int flag){auto owner=std::make_unique<Obj>(Obj{1});'
                    'auto *raw=owner.get();'+body+'}\n')
    proof,source,fn,sinks=inspect(path,'eval')
    assert len(sinks)==1
    assert proof._static_proof(fn,sinks[0],source,'c++')==expected


def test_nullable_owner_parameter_rejected(tmp_path):
    path=tmp_path/'parameter.cpp'
    path.write_text('#include <memory>\nstruct Obj { int v; };\n'
                    'int eval(std::unique_ptr<Obj> owner){auto *raw=owner.get();'
                    'if(!owner){return -1;}return raw->v;}\n')
    proof,source,fn,sinks=inspect(path,'eval')
    assert proof._static_proof(fn,sinks[0],source,'c++')=='outside_narrow_whitelist'


@pytest.mark.parametrize('kind,body,expect',[
    ('reset','if(flag){owner.reset();}return raw->v;','alert'),
    ('by_value','if(flag){take(std::move(owner));}return raw->v;','alert'),
    ('guard','if(flag){owner.reset();return -1;}return raw->v;','quiet'),
])
def test_live_adjudicate(tmp_path,kind,body,expect):
    path=tmp_path/(kind+'.cpp')
    path.write_text('#include <memory>\n#include <utility>\n#include <cstdio>\n#include <cstdlib>\n'
                    'struct Obj { int v; };\n'
                    'static void take(std::unique_ptr<Obj> x){(void)x;}\n'
                    'static void touch(std::unique_ptr<Obj>& x){(void)x;}\n'
                    'int eval(int flag){auto owner=std::make_unique<Obj>(Obj{1});'
                    'auto *raw=owner.get();'+body+'}\n'
                    'int main(int argc,char**argv){int v=eval(argc>1?std::atoi(argv[1]):0);'
                    'std::printf("VR_RET=%d\\n",v);return 0;}\n')
    result=adjudicate(kind,path,{'mode':'argv','trigger_args':['1'],
        'benign_args':[['0']],'target_op':'eval','oracle':'ubsan_asan'},
        'eval',family='cpp_ptr_uaf',language='c++',std='c++17')
    if expect=='alert':
        assert result['dynamic_verdict']=='confirmed_trigger'
        assert result['crash']['crash_kind']=='asan:heap-use-after-free'
        assert result['sink_match'] and result['static_expectation']=='alert'
    else:
        assert result['dynamic_verdict']=='verified_guarded'
        assert result['static_expectation']=='quiet'
        assert result['proof_kind']=='narrow_ast_ptruaf_early_return'


def test_local_seed_and_auto_raw(tmp_path):
    seed=load_seed(ROOT/'seeds/cpp_ptr_uaf_seed01')
    path=tmp_path/'seed.cpp'
    path.write_text('#include <memory>\nstruct Entry { int value; };\n'+seed['after'])
    proof,source,fn,sinks=inspect(path,'read_entry')
    assert len(sinks)==1
    assert proof._static_proof(fn,sinks[0],source,'c++')=='narrow_ast_ptruaf_early_return'
    path=tmp_path/'auto_raw.cpp'
    path.write_text('#include <memory>\nstruct Obj { int v; };\n'
                    'int eval(int flag){auto owner=std::make_unique<Obj>(Obj{1});'
                    'auto raw=owner.get();if(flag){owner.reset();return -1;}return raw->v;}\n')
    proof,source,fn,sinks=inspect(path,'eval')
    assert proof._static_proof(fn,sinks[0],source,'c++')=='narrow_ast_ptruaf_early_return'
