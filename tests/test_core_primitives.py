import json
from pathlib import Path
import pytest
from varyroot_v2.core import schemas
from varyroot_v2.core.llm import Client, private_key, BudgetCapReached, parse_content
from varyroot_v2.core.config import TMP_ROOT
from varyroot_v2.core.sandbox import compile_sanitizer, run_isolated, symbolize_sanitizer_log, measure_coverage_regions

def test_schemas_and_json():
    seed = dict(status="ready_for_stage_b", seed_id="s", family="npd", language="c", std="c11", oracle="ubsan_asan", target_function="f", harness_files={"before":"b.c","after":"a.c"}, toolchain={}, source_sha256="x", assumptions=[], introduced_macros_and_stubs=[],
                trigger_args=["0"], benign_args=[["1"]],
                oracle_observations={"before":"confirmed_trigger","after":"guarded_on_input"},
                s0={"id":"S0","scope":"C NPD","clauses":[{"clause_id":"s","text":"s"}]}, hypotheses=[{"id":"H1","scope":"C NPD","clauses":[{"clause_id":"a","text":"a"}]},{"id":"H2","scope":"C NPD","clauses":[{"clause_id":"b","text":"b"}]}])
    assert schemas.validate_seed_bundle(seed) is seed
    for fn, obj in ((schemas.validate_calibration_bundle,dict(seed_id="s",status="unresolved",hypotheses_and_predictions={},dynamic_observations=[],static_proofs_and_split={"stage_c_split":{"w_pos_ids":[],"w_neg_ids":[],"undetermined_ids":[]}})),
                    (schemas.validate_pack_meta,dict(slots=[],slot_priorities={},default_priority=0,
                                                     contract_signatures={},contract_file="x")),
                    (schemas.validate_paired_eval,dict(pairs=[]))):
        assert fn(obj) is obj
    with pytest.raises(ValueError):
        schemas.validate_seed_bundle({**seed,"benign_args":[]})
    assert parse_content('```json\n{"ok":true}\n```') == {"ok":True}

def test_private_key_and_budget(tmp_path):
    key = tmp_path/"dummy.key"
    key.write_text("sk-dummy")
    key.chmod(0o600)
    assert private_key(key) == "sk-dummy"
    key.chmod(0o644)
    with pytest.raises(PermissionError):
        private_key(key)
    key.chmod(0o600)
    client = Client(key,.000001,tmp_path/"ledger.json")
    with pytest.raises(BudgetCapReached):
        client.ask([{"role":"user","content":"Return JSON."}],max_tokens=1000)
    assert not (tmp_path/"ledger.json").exists()

def test_real_sanitizer_and_coverage():
    TMP_ROOT.mkdir(exist_ok=True)
    from tempfile import TemporaryDirectory
    with TemporaryDirectory(dir=TMP_ROOT) as directory:
        src=Path(directory)/"sample.c"
        binary=Path(directory)/"sample.bin"
        src.write_text('#include <stdio.h>\n#include <stdlib.h>\nint target(int *p){return *p;}\nint main(int c,char **v){int x=4; int z=target(atoi(v[1])?&x:0);printf("VR_RET=%d\\n",z);return 0;}\n')
        compile_sanitizer(src,binary,language="c",std="c11")
        crash=run_isolated(binary,["0"])
        assert crash.returncode != 0
        info=symbolize_sanitizer_log(crash.stderr,binary,target_fn_span=(3,3,"target"))
        assert info["crash_kind"]
        ok=run_isolated(binary,["1"])
        assert ok.returncode == 0
        cov=measure_coverage_regions(src,["1"],language="c",std="c11",target_function="target")
        assert cov["regions"] and "VR_RET=4" in cov["stdout"]

def test_shared_toolchain_metadata_and_ast(tmp_path):
    import hashlib
    from varyroot_v2.core.sandbox import (SANITIZER_FLAGS,COVERAGE_FLAGS,
        dump_ast_json,toolchain_metadata)
    path=tmp_path/"tool.c"
    path.write_text("int tool(void) { return 1; }\n")
    meta=toolchain_metadata(path)
    assert meta["compiler"]=="/usr/bin/clang-18"
    assert meta["source_sha256"]==hashlib.sha256(path.read_bytes()).hexdigest()
    assert all(flag in meta["flags"] for flag in SANITIZER_FLAGS)
    coverage=toolchain_metadata(path,coverage=True)
    assert all(flag in coverage["flags"] for flag in COVERAGE_FLAGS)
    assert any(n.get("name")=="tool" for n in dump_ast_json(path).get("inner",[]))


def test_llm_client_retries_transient_transport_and_does_not_retry_http_401(tmp_path,monkeypatch):
    import io
    import http.client
    from urllib.error import HTTPError, URLError
    from varyroot_v2.core import llm
    monkeypatch.setattr(llm,'_RETRY_DELAYS',(0.0,0.0),raising=False)
    monkeypatch.setattr(llm,'private_key',lambda path:'sk-test')
    payload=json.dumps({'choices':[{'finish_reason':'stop','message':{'content':'{"ok":true}'}}],
        'usage':{'prompt_tokens':1,'completion_tokens':1}}).encode()
    for case,(errors,expected) in enumerate((([URLError('offline'),URLError('offline')],3),
                            ([HTTPError('x',503,'busy',None,None)],2),
                            ([http.client.RemoteDisconnected('closed')],2))):
        attempts=[]
        def fake_open(req,timeout):
            attempts.append(1)
            if len(attempts)<=len(errors): raise errors[len(attempts)-1]
            return io.BytesIO(payload)
        monkeypatch.setattr(llm,'urlopen',fake_open)
        client=Client(tmp_path/'unused',1.0,tmp_path/f'ledger_{case}.json')
        assert client.ask([{'role':'user','content':'Return JSON.'}],max_tokens=16)=={'ok':True}
        assert len(attempts)==expected and client.calls==1
    attempts=[]
    def unauthorized(req,timeout):
        attempts.append(1); raise HTTPError('x',401,'unauthorized',None,None)
    monkeypatch.setattr(llm,'urlopen',unauthorized)
    client=Client(tmp_path/'unused',1.0,tmp_path/'unauthorized.json')
    with pytest.raises(RuntimeError,match='^llm_transport_HTTPError$'):
        client.ask([{'role':'user','content':'Return JSON.'}],max_tokens=16)
    assert len(attempts)==1 and client.calls==0 and client.spent==0


def test_wave1b_llm_post_response_budget_overrun_is_persisted(tmp_path,monkeypatch):
    import io
    from varyroot_v2.core import llm
    monkeypatch.setattr(llm,'private_key',lambda path:'sk-test')
    payload=json.dumps({'choices':[{'finish_reason':'stop','message':{'content':'{"ok":true}'}}],
        'usage':{'prompt_tokens':1,'completion_tokens':1000000}}).encode()
    monkeypatch.setattr(llm,'urlopen',lambda req,timeout:io.BytesIO(payload))
    client=Client(tmp_path/'unused',.001,tmp_path/'ledger.json')
    cost=llm.estimate_usd({'hit':0,'miss':1,'output':1000000})
    with pytest.raises(BudgetCapReached,match='budget_cap_reached'):
        client.ask([{'role':'user','content':'Return JSON.'}],max_tokens=16)
    assert client.calls==1 and client.spent==pytest.approx(cost)
    ledger=json.loads((tmp_path/'ledger.json').read_text())
    assert len(ledger)==1 and ledger[0]['usd']==pytest.approx(cost)
