from pathlib import Path
import pytest
from varyroot_v2.stage_a.intake import load_seed, InputLeakError, map_before_line_to_after
from varyroot_v2.stage_a.harness import assemble, check_harness
from varyroot_v2.stage_a.pipeline import run

SEED=Path(__file__).resolve().parents[1]/"seeds/npd_seed01"

def response():
    return {"prefix":'#include <stdio.h>\n#include <stdlib.h>\nstruct hdr { int len; };\nstruct hdr *alloc_hdr(const char *raw);\nvoid log_err(const char *msg);',
            "stubs":'struct hdr *alloc_hdr(const char *raw){static struct hdr h={7}; return atoi(raw)?&h:0;}\nvoid log_err(const char *msg){(void)msg;}',
            "driver_main":'int main(int argc,char **argv){int r=parse_hdr(argv[1]); printf("VR_RET=%d\\n",r); return 0;}',
            "trigger_args":["0"],"benign_args":[["1"]],"target_expr":"h->len","assumptions":[]}

class FakeClient:
    def __init__(self, broken=False):
        self.calls=0;self.broken=broken
    def ask(self,messages,*,max_tokens):
        self.calls+=1
        if self.calls%2==1:
            r=response()
            if self.broken:
                r["trigger_args"]=["1"]
            return r
        return {"s0":{"id":"S0","scope":"C NPD","clauses":[{"clause_id":"S0.c1","text":"Null dereference is unsafe"}]},"hypotheses":[
            {"id":"H1","scope":"C NPD","clauses":[{"clause_id":"H1.c1","text":"Logging guard may suffice"}],"distinguishing_scenario":"new guard logs but falls through","prediction":"safe"},
            {"id":"H2","scope":"C NPD","clauses":[{"clause_id":"H2.c1","text":"Logging guard does not exit"}],"distinguishing_scenario":"new guard logs but falls through","prediction":"vulnerable"}]}

def test_patch_replay_and_mapping():
    seed=load_seed(SEED)
    assert map_before_line_to_after(seed["patch"],3)==7
    assert seed["added"]==[3,4,5,6]

def test_leak_screen(tmp_path):
    from shutil import copytree
    copytree(SEED,tmp_path/"seed")
    path=tmp_path/"seed"/"seed.json"
    path.write_text(path.read_text()+"\nCVE-1234-5678")
    with pytest.raises(InputLeakError):
        load_seed(tmp_path/"seed")

def test_harness_gate():
    seed=load_seed(SEED)
    pair=assemble(seed,response())
    assert check_harness(pair,seed)
    bad=response();bad["prefix"]+="\n#define parse_hdr fake"
    with pytest.raises(ValueError):
        assemble(seed,bad)

def test_pipeline_ready_and_retry(tmp_path):
    good=FakeClient()
    result=run(SEED,tmp_path/"good",good,max_tokens=512)
    assert result["status"]=="ready_for_stage_b"
    assert result["oracle_observations"]["after"]=="guarded_on_input"
    bad=FakeClient(broken=True)
    failed=run(SEED,tmp_path/"bad",bad,max_tokens=512)
    assert failed["status"]=="harness_failed"

def test_prefix_smuggling_and_registered_stub():
    seed=load_seed(SEED)
    seed["before"]="int parse_hdr(const char *raw) { return helper(raw); }\n"
    seed["after"]=seed["before"]
    response_obj=response()
    response_obj["prefix"]='#include <stdio.h>\n#include <stdlib.h>\nstruct hdr {int len;};\nint helper(const char *raw) { return atoi(raw); }'
    pair=assemble(seed,response_obj)
    with pytest.raises(ValueError,match="prefix_stub_smuggling"):
        check_harness(pair,seed)
    response_obj["prefix"]='#include <stdio.h>\n#include <stdlib.h>\nstruct hdr {int len;};\nint helper(const char *raw);\nstruct hdr *alloc_hdr(const char *raw);\nvoid log_err(const char *msg);'
    response_obj["stubs"]='int helper(const char *raw) { return atoi(raw); }\n'+response_obj["stubs"]
    assert check_harness(assemble(seed,response_obj),seed)

def test_hypothesis_gate_rejects_missing_opposition():
    from varyroot_v2.stage_a.hypothesis import validate_hypotheses
    with pytest.raises(ValueError,match="opposite"):
        validate_hypotheses({"s0":{"id":"S0","scope":"C NPD","clauses":[{"clause_id":"s","text":"s"}]},"hypotheses":[
            {"id":"H1","scope":"C NPD","clauses":[{"clause_id":"a","text":"a"}],"distinguishing_scenario":"same","prediction":"safe"},
            {"id":"H2","scope":"C NPD","clauses":[{"clause_id":"b","text":"b"}],"distinguishing_scenario":"same","prediction":"safe"}]})


def _real_seed(tmp_path, family, before, after, target='target'):
    from varyroot_v2.stage_a.fetch_seed import fetch_seed
    ext='.cpp' if family.startswith('cpp_') else '.c'
    left=tmp_path/('left'+ext); right=tmp_path/('right'+ext)
    left.write_text(before);right.write_text(after)
    directory=tmp_path/'seed'
    fetch_seed(before_file=left,after_file=right,target_function=target,family=family,out=directory)
    return directory


def test_real_format_replacement_reaches_stage_b(tmp_path):
    from varyroot_v2.stage_a.oracle import observe
    from varyroot_v2.stage_a.hypothesis import generate
    from varyroot_v2.stage_b.intake import load_intake
    before='int target(const char *msg) {\n  char out[64];\n  return snprintf(out, sizeof(out), msg);\n}\n'
    after='int target(const char *msg) {\n  char out[64];\n  return snprintf(out, sizeof(out), "%s", msg);\n}\n'
    directory=_real_seed(tmp_path,'fmtstr',before,after)
    seed=load_seed(directory)
    answer={"prefix":"#include <stdio.h>","stubs":"",
        "driver_main":'int main(int argc,char **argv) { int r=target(argv[1]); printf("VR_RET=%d\\n",r); return 0; }',
        "trigger_args":["%s%s%s%s%s%s%s%s"],"benign_args":[["hello"]],"target_expr":"snprintf(out, sizeof(out), msg)","assumptions":[]}
    pair=assemble(seed,answer)
    assert check_harness(pair,seed)
    observation=observe(seed,pair)
    assert observation['after']=='remediated_on_input'
    class Client:
        calls=0
        def ask(self,messages,*,max_tokens):
            self.calls+=1
            if self.calls==1:return answer
            assert 'after=remediated_on_input' in messages[0]['content']
            assert 'after=guarded_on_input' not in messages[0]['content']
            from varyroot_v2.core.families import get_family
            assert get_family('fmtstr').scope_label in messages[0]['content'] and 'positive axes:' in messages[0]['content']
            return {
                's0':{'id':'S0','scope':'format fix','clauses':[{'clause_id':'s','text':'constant format'}]},
                'hypotheses':[{'id':'H1','scope':'format fix','clauses':[{'clause_id':'a','text':'a'}],
                    'distinguishing_scenario':'new wrapper','prediction':'safe'},
                    {'id':'H2','scope':'format fix','clauses':[{'clause_id':'b','text':'b'}],
                    'distinguishing_scenario':'new wrapper','prediction':'vulnerable'}]}
    out=tmp_path/'stage_a'; bundle=run(directory,out,Client(),max_tokens=512)
    assert bundle['status']=='ready_for_stage_b'
    assert bundle['oracle_observations']['after']=='remediated_on_input'
    assert load_intake(out/'seed_bundle.json')['seed']['family']=='fmtstr'


def test_real_pure_delete_remediation(tmp_path):
    from varyroot_v2.stage_a.oracle import observe
    before='int target(int flag) {\n  int *p = malloc(sizeof(int));\n  *p = 3;\n  if (flag) { free(p); }\n  return *p;\n}\n'
    after='int target(int flag) {\n  int *p = malloc(sizeof(int));\n  *p = 3;\n  return *p;\n}\n'
    seed=load_seed(_real_seed(tmp_path,'uaf_df',before,after))
    answer={"prefix":"#include <stdlib.h>\n#include <stdio.h>","stubs":"",
      "driver_main":'int main(int argc,char **argv) { int r=target(argv[1][0]==\'1\'); printf("VR_RET=%d\\n",r); return 0; }',
      "trigger_args":["1"],"benign_args":[["0"]],"target_expr":"*p","assumptions":[]}
    pair=assemble(seed,answer)
    assert not pair['after_added']
    assert check_harness(pair,seed)
    assert observe(seed,pair)['after']=='remediated_on_input'


def test_constructor_binding_and_observe(tmp_path):
    from varyroot_v2.stage_a.oracle import observe
    from varyroot_v2.core.sandbox import dump_ast_json
    before='Box::Box(std::unique_ptr<int> p) {\n  if (!p) { v=0; return; }\n  auto q=std::move(p);\n  v=*p;\n}\n'
    after='Box::Box(std::unique_ptr<int> p) {\n  if (!p) { v=0; return; }\n  auto q=std::move(p);\n  if (!p) { v=-1; return; }\n  v=*p;\n}\n'
    seed=load_seed(_real_seed(tmp_path,'cpp_uam',before,after,target='Box::Box'))
    seed['meta'].pop('family')
    answer={"prefix":"#include <memory>\n#include <utility>\n#include <cstdio>\nstruct Box { int v; Box(std::unique_ptr<int> p); };",
      "stubs":"","driver_main":'int main(int argc,char **argv) { Box b(argv[1][0]==\'1\'?std::make_unique<int>(3):nullptr); std::printf("VR_RET=%d\\n",b.v); }',
      "trigger_args":["1"],"benign_args":[["0"]],"target_expr":"*p","assumptions":[]}
    pair=assemble(seed,answer)
    assert check_harness(pair,seed)
    path=tmp_path/'ctor.cpp';path.write_text(pair['after'])
    assert any(n.get('kind')=='CXXConstructorDecl' for n in dump_ast_json(path,language='c++',std='c++17',target_function='Box')['inner'])
    assert observe(seed,pair)['after']=='guarded_on_input'


def test_fake_after_skips_patch_and_fault(tmp_path):
    from varyroot_v2.stage_a.oracle import observe
    before='int target(int x) {\n  return 10/x;\n}\n'
    after='int target(int x) {\n#define PATCHED_TARGET\n  if (x==0) return 0;\n  return 10/x;\n}\n'
    seed=load_seed(_real_seed(tmp_path,'dbz',before,after))
    answer={"prefix":"#include <stdio.h>","stubs":"",
      "driver_main":'int main(int argc,char **argv) { int r=0;\n#ifndef PATCHED_TARGET\n r=target(argv[1][0]==\'0\'?0:1);\n#endif\n printf("VR_RET=%d\\n",r); return 0; }',
      "trigger_args":["0"],"benign_args":[["1"]],"target_expr":"10/x","assumptions":[]}
    pair=assemble(seed,answer)
    assert check_harness(pair,seed)
    unprofiled={**seed,'meta':{k:v for k,v in seed['meta'].items() if k!='family'}}
    assert observe(unprofiled,pair)['after']=='after_clean_run'
    class Client:
        def ask(self,messages,*,max_tokens): return answer
    assert run(seed_dir=tmp_path/'seed',out=tmp_path/'rejected',client=Client())['status']=='harness_failed'


def test_truncated_response_retries_with_default_token_limit(tmp_path):
    class Client:
        def __init__(self):
            self.calls = 0
            self.inner = FakeClient()
            self.prompts = []
            self.limits = []
        def ask(self, messages, *, max_tokens):
            self.calls += 1
            self.prompts.append(messages[0]['content'])
            self.limits.append(max_tokens)
            if self.calls == 1:
                raise ValueError('truncated_llm_response')
            return self.inner.ask(messages, max_tokens=max_tokens)
    client = Client()
    result = run(SEED, tmp_path/'retry', client)
    assert result['status'] == 'ready_for_stage_b'
    assert client.calls == 3
    assert client.limits == [16384] * 3
    assert 'truncated_llm_response' in client.prompts[1]
    assert 'driver_main itself must literally contain VR_RET=' in client.prompts[0]
    assert 'Never use #define for any identifier appearing inside the target function body' in client.prompts[0]
    assert 'call the target function appropriately' in client.prompts[0]


def test_three_truncated_responses_persist_failure_and_budget_raises(tmp_path):
    import json
    from varyroot_v2.core.llm import BudgetCapReached
    class Client:
        def __init__(self, error):
            self.calls = 0
            self.error = error
        def ask(self, messages, *, max_tokens):
            self.calls += 1
            raise self.error
    truncated = Client(ValueError('truncated_llm_response'))
    result = run(SEED, tmp_path/'failed', truncated)
    assert result == {'status':'harness_failed','diagnostic':'truncated_llm_response','attempts':3,
                      'attempt_diagnostics':['truncated_llm_response'] * 3}
    assert truncated.calls == 3
    assert json.loads((tmp_path/'failed'/'seed_bundle.json').read_text()) == result
    budget = Client(BudgetCapReached('budget_cap_reached'))
    with pytest.raises(BudgetCapReached, match='budget_cap_reached'):
        run(SEED, tmp_path/'budget', budget)
    assert budget.calls == 1


def test_prefix_macro_collision_names_identifier():
    seed = load_seed(SEED)
    answer = response()
    answer['prefix'] += '\n#define len 7'
    with pytest.raises(ValueError, match='prefix_redefines_target_body_identifier:len'):
        assemble(seed, answer)


def test_before_clean_run_reports_return_code_and_crash_kind():
    from varyroot_v2.stage_a.oracle import observe
    seed = load_seed(SEED)
    answer = response()
    answer['stubs'] = answer['stubs'].replace('return atoi(raw)?&h:0;', 'return &h;')
    pair = assemble(seed, answer)
    with pytest.raises(ValueError, match='before_not_confirmed_trigger:rc=0,kind=None'):
        observe(seed, pair)


def test_observe_rejects_before_crashing_on_benign_args(monkeypatch):
    from types import SimpleNamespace
    from varyroot_v2.stage_a import oracle

    seed = load_seed(SEED)
    pair = assemble(seed, response())
    monkeypatch.setattr(oracle, "compile_sanitizer", lambda *a, **k: None)
    monkeypatch.setattr(oracle, "symbolize_sanitizer_log",
                        lambda *a, **k: {"crash_kind": "asan:test", "crash_line": None,
                                        "crash_function": pair["target"]})
    monkeypatch.setattr(oracle, "measure_coverage_regions",
                        lambda *a, **k: {"regions": [], "stdout": "VR_RET=0\n"})

    for failure in (
        {"returncode": 1, "stderr": "", "stdout": ""},
        {"returncode": 0, "stderr": "runtime error: test", "stdout": "VR_RET=0\n"},
        {"returncode": 0, "stderr": "", "stdout": "missing return marker\n"},
    ):
        called = []

        def fake_run(binary, args):
            called.append(binary.name)
            if binary.name == "harness_before.bin" and args == ["0"]:
                return SimpleNamespace(returncode=1, stderr="AddressSanitizer", stdout="")
            if binary.name == "harness_before.bin" and args == ["1"]:
                return SimpleNamespace(**failure)
            return SimpleNamespace(returncode=0, stderr="", stdout="VR_RET=0\n")

        monkeypatch.setattr(oracle, "run_isolated", fake_run)
        with pytest.raises(ValueError, match="^before_benign_not_clean$"):
            oracle.observe(seed, pair)
        assert called == ["harness_before.bin", "harness_before.bin"]
        assert "harness_after.bin" not in called
