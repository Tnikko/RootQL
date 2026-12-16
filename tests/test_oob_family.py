from varyroot_v2.stage_b.proofs import get_proof

def test_oob_proof_registered():
    proof = get_proof("oob")
    assert callable(proof.find_sinks)
    assert callable(proof._static_proof)

from pathlib import Path
import pytest
from varyroot_v2.core.sandbox import dump_ast_json


def judge(tmp_path, body, *, params="int idx", setup="int buf[8] = {1,2,3,4,5,6,7,8};"):
    from varyroot_v2.stage_b.proofs import get_proof
    source=("#include <stdlib.h>\n#include <string.h>\n#include <stdio.h>\n"
            "int target("+params+") { "+setup+" "+body+" }\n")
    path=tmp_path/"witness.c"
    path.write_text(source)
    proof=get_proof("oob")
    fn=proof._function(dump_ast_json(path),"target")
    sinks=proof.find_sinks(fn,source)
    kind=proof._static_proof(fn,sinks[0],source,"c") if sinks else "missing"
    return kind,proof._axis(fn,kind,sinks),sinks


@pytest.mark.parametrize(("body","axis"),[
    ("if (idx < 0) { return -1; } return buf[idx];","direct_oob_index"),
    ("if (idx < 0 || idx > 8) { return -1; } return buf[idx];","off_by_one_index"),
    ("if (idx >= 8) { return -1; } return buf[idx];","negative_index_oob"),
    ("if (idx >= 8) { puts(\"large\"); } return buf[idx];","non_exiting_bounds_check"),
])
def test_positive_index_axes(tmp_path,body,axis):
    kind,got,sinks=judge(tmp_path,body)
    assert kind=="outside_narrow_whitelist"
    assert got==axis
    assert len(sinks)==1


@pytest.mark.parametrize(("body","axis"),[
    ("if (idx < 0 || idx >= 8) { return -1; } return buf[idx];","early_return_bounds_guard"),
    ("if (idx < 0) { return -1; } if (idx >= 8) { return -1; } return buf[idx];","early_return_bounds_guard"),
    ("if (idx < 0 || idx >= 8) { goto out; } int v=buf[idx]; return v; out: return -1;","early_goto_bounds_guard"),
    ("if (idx >= 0 && idx < 8) { return buf[idx]; } return -1;","positive_range_branch"),
    ("if (idx < 0) { idx=0; } if (idx >= 8) { idx=7; } return buf[idx];","clamp_bound"),
    ("int sum=0; for (int i=0; i<idx; i++) { if (i>=8) { break; } sum+=buf[i]; } return sum;","bounded_loop_index"),
])
def test_guard_index_axes(tmp_path,body,axis):
    kind,got,sinks=judge(tmp_path,body)
    assert kind=="narrow_ast_"+axis
    assert got==axis
    assert len(sinks)==1


@pytest.mark.parametrize("index",(2,0,7))
def test_const_in_bounds_index_proof(tmp_path,index):
    kind,axis,sinks=judge(
        tmp_path,f"if (idx <= 0) {{ return -1; }}\nreturn buf[{index}];")
    assert len(sinks)==1
    assert (kind,axis)==("narrow_ast_const_in_bounds_index","const_in_bounds_index")


@pytest.mark.parametrize(("body","setup"),[
    ("return buf[8];",None),
    ("return buf[-1];",None),
    ("return buf[0] + buf[1];",None),
    ("return p[2];","int *p = malloc(32);"),
    ("{ int buf[2] = {1,2}; return buf[0]; }",None),
])
def test_const_index_unsound_shapes_rejected(tmp_path,body,setup):
    if setup is None:
        kind,_,_=judge(tmp_path,body)
    else:
        kind,_,_=judge(tmp_path,body,setup=setup)
    assert kind=="outside_narrow_whitelist"


@pytest.mark.parametrize(("body","proof"),[
    ("memset(dst,1,n); return dst[0];","outside_narrow_whitelist"),
    ("if (n > sizeof(dst)) { return -1; } memcpy(dst,src,n); return dst[0];","narrow_ast_early_return_bounds_guard"),
    ("if (n > sizeof(dst)) { n=sizeof(dst); } memcpy(dst,src,n); return dst[0];","narrow_ast_clamp_bound"),
])
def test_copy_sink_and_guards(tmp_path,body,proof):
    kind,axis,sinks=judge(tmp_path,body,params="size_t n",
        setup="char dst[16]={0}; char src[64]={1};")
    assert kind==proof
    assert len(sinks)==1
    assert axis==("oob_lib_copy_sink" if proof=="outside_narrow_whitelist" else proof.removeprefix("narrow_ast_"))


@pytest.mark.parametrize(("params","setup","body","kind","axis"),[
    ("char *dst, const char *src, int len","",
     "if (len > 16) { return -1; }\nmemcpy(dst,src,len); return dst[0];",
     "outside_narrow_whitelist","neg_size_arg_copy"),
    ("int len","char dst[16]={0}; char src[64]={1};",
     "if (len > 16) { return -1; }\nmemcpy(dst,src,len); return dst[0];",
     "outside_narrow_whitelist","neg_size_arg_copy"),
    ("int len","char dst[16]={0}; char src[64]={1};",
     "if (len < 0 || len > 16) { return -1; }\nmemcpy(dst,src,len); return dst[0];",
     "narrow_ast_early_return_bounds_guard","early_return_bounds_guard"),
])
def test_neg_size_arg_copy_static(tmp_path,params,setup,body,kind,axis):
    got_kind,got_axis,sinks=judge(tmp_path,body,params=params,setup=setup)
    assert (got_kind,got_axis)==(kind,axis)
    assert len(sinks)==1


@pytest.mark.parametrize("body",[
    "if (idx < 0 || idx > 8) { return -1; } return buf[idx];",
    "if (idx >= 8) { return -1; } return buf[idx];",
    "int *escape=&idx; (void)escape; if (idx < 0 || idx >= 8) { return -1; } return buf[idx];",
    "idx &= 7; return buf[idx];",
    "int sum=0; for (int i=0; i<idx; i++) { sum+=buf[i]; } return sum;",
    "int sum=0; for (int i=0; i<idx; i++) { if (i>=8) { break; } else { i=100; } sum+=buf[i]; } return sum;",
])
def test_unsound_index_shapes_rejected(tmp_path,body):
    kind,_,_=judge(tmp_path,body)
    assert kind=="outside_narrow_whitelist"



def dynamic(tmp_path,body,trigger,benign,*,copy=False):
    from varyroot_v2.stage_b.adjudicator import adjudicate
    if copy:
        prefix=("#include <stdlib.h>\n#include <stdio.h>\n#include <string.h>\n"
                "int target(size_t n) { char dst[16]={0}; char src[64]={1}; ")
        main=("int main(int argc,char **argv){int r=target((size_t)strtoul(argv[1],0,10));"
              "printf(\"VR_RET=%d\\n\",r);return 0;}\n")
    else:
        prefix=("#include <stdlib.h>\n#include <stdio.h>\n#include <string.h>\n"
                "int target(int idx) { int buf[8]={1,2,3,4,5,6,7,8}; ")
        main=("int main(int argc,char **argv){int r=target(atoi(argv[1]));"
              "printf(\"VR_RET=%d\\n\",r);return 0;}\n")
    path=tmp_path/"witness.c"
    if copy:
        body=body.replace("} memcpy", "}\n memcpy")
    path.write_text(prefix+body+" }\n"+main)
    return adjudicate("oob",path,{"trigger_args":[str(trigger)],"benign_args":[[str(benign)]]},
                      "target",family="oob")


@pytest.mark.parametrize(("body","axis","trigger","benign","copy"),[
    ("if (idx < 0) { return -1; } return buf[idx];","direct_oob_index",8,2,False),
    ("if (idx < 0 || idx > 8) { return -1; } return buf[idx];","off_by_one_index",8,2,False),
    ("if (idx >= 8) { return -1; } return buf[idx];","negative_index_oob",-1,2,False),
    ("if (idx >= 8) { puts(\"bad\"); } return buf[idx];","non_exiting_bounds_check",8,2,False),
    ("memset(dst,1,n); return dst[0];","oob_lib_copy_sink",24,4,True),
    ("memcpy(dst,src,n); return dst[0];","oob_lib_copy_sink",24,4,True),
])
def test_dynamic_positive_axes(tmp_path,body,axis,trigger,benign,copy):
    result=dynamic(tmp_path,body,trigger,benign,copy=copy)
    assert (result["dynamic_verdict"],result["sink_match"],result["static_expectation"],
            result["mechanical_axis"])==("confirmed_trigger",True,"alert",axis),result


def test_dynamic_neg_size_arg_copy(tmp_path):
    from varyroot_v2.stage_b.adjudicator import adjudicate
    source=("#include <stdlib.h>\n#include <stdio.h>\n#include <string.h>\n"
            "int target(char *dst, const char *src, int len) {\n"
            "if (len > 16) { return -1; }\n"
            "memcpy(dst, src, len);\n"
            "return dst[0];\n"
            "}\n"
            "int main(int argc, char **argv) {\n"
            "char dst[16]={0}; char src[64]={1};\n"
            "int r=target(dst, src, atoi(argv[1]));\n"
            "printf(\"VR_RET=%d\\n\",r); return 0;\n"
            "}\n")
    path=tmp_path/"witness.c"
    path.write_text(source)
    result=adjudicate("oob",path,{"trigger_args":["-1"],"benign_args":[["4"]]},
                      "target",family="oob")
    assert (result["dynamic_verdict"],result["sink_match"],
            result["static_expectation"],result["mechanical_axis"])==(
            "confirmed_trigger",True,"alert","neg_size_arg_copy"),result


@pytest.mark.parametrize(("body","axis","trigger","benign","copy"),[
    ("if (idx < 0 || idx >= 8) { return -1; } return buf[idx];","early_return_bounds_guard",8,2,False),
    ("if (idx < 0) { return -1; } if (idx >= 8) { return -1; } return buf[idx];","early_return_bounds_guard",8,2,False),
    ("if (idx < 0 || idx >= 8) { goto out; } int v=buf[idx]; return v; out: return -1;","early_goto_bounds_guard",8,2,False),
    ("if (idx >= 0 && idx < 8) { return buf[idx]; } return -1;","positive_range_branch",8,2,False),
    ("if (idx < 0) { idx=0; } if (idx >= 8) { idx=7; } return buf[idx];","clamp_bound",8,2,False),
    ("int sum=0; for (int i=0; i<idx; i++) { if (i>=8) { break; } sum+=buf[i]; } return sum;","bounded_loop_index",12,3,False),
    ("if (n > sizeof(dst)) { return -1; } memcpy(dst,src,n); return dst[0];","early_return_bounds_guard",24,4,True),
    ("if (n > sizeof(dst)) { n=sizeof(dst); } memcpy(dst,src,n); return dst[0];","clamp_bound",24,4,True),
    ("if (idx <= 0) { return -1; }\nreturn buf[2];","const_in_bounds_index",0,1,False),
])
def test_dynamic_guard_axes(tmp_path,body,axis,trigger,benign,copy):
    result=dynamic(tmp_path,body,trigger,benign,copy=copy)
    assert (result["dynamic_verdict"],result["static_expectation"],
            result["proof_kind"],result["mechanical_axis"])==(
            "verified_guarded","quiet","narrow_ast_"+axis,axis),result



def test_family_metadata_and_prompt_switch(tmp_path,monkeypatch):
    from varyroot_v2.core.families import FAMILIES
    from varyroot_v2.stage_c.scaffold import render_scaffold
    from varyroot_v2.stage_c import synthesizer
    profile=FAMILIES["oob"]
    assert (profile.stem,profile.language,profile.std)==("oob","c","c11")
    assert len(profile.pos_axis_catalog)==7 and len(profile.neg_axis_catalog)==7
    assert "neg_size_arg_copy" in profile.pos_axis_catalog
    assert "const_in_bounds_index" in profile.neg_axis_catalog
    assert "const_oob_index" in profile.pos_axis_catalog
    assert "const_pos_unknown_copy" in profile.neg_axis_catalog
    assert profile.probe_spec["sink_line"]==4
    assert profile.contract_hooks==("customAllocCall","customBoundedCopyCall",
                                    "customAllocWriteSink","customFixedBufWriteCall")
    scaffold=render_scaffold(tmp_path/"oob",{"contract_roles":list(profile.contract_hooks)},family="oob")
    assert scaffold["synth_guidance"]==profile.synth_guidance
    assert "source must be an Expr" in scaffold["spec_card"]
    assert "unbounded Expr" in scaffold["spec_card"]
    prompts=[]
    class Client:
        def ask(self,messages,**kwargs):
            prompts.append(messages[0]["content"])
            return {"qll":"predicate demo() { none() }"}
    monkeypatch.setattr(synthesizer.gates,"run_gates",lambda *args:{"gate5_probe":{}})
    context={"s0":{},"s_star":{},"sources":{},"by_id":{},
             "w_pos_ids":[],"w_neg_ids":[]}
    synthesizer.run_synthesis(Client(),context,scaffold,max_rounds=1)
    assert "Prefer GuardCondition.ensuresEq" not in prompts[-1]
    for family,roles in (("npd",["customNullableReturn"]),
                         ("uaf_df",["customFreeCall"])):
        other=render_scaffold(tmp_path/family,{"contract_roles":roles},family=family)
        prompts.clear()
        synthesizer.run_synthesis(Client(),context,other,max_rounds=1)
        assert FAMILIES[family].synth_guidance in prompts[-1]
        assert ("Prefer GuardCondition.ensuresEq" in prompts[-1])==(family=="npd")


def test_seed_offline_end_to_end(tmp_path):
    from varyroot_v2.stage_a.intake import load_seed
    from varyroot_v2.stage_a.harness import assemble, check_harness
    from varyroot_v2.stage_a.oracle import observe
    from varyroot_v2.stage_b.adjudicator import adjudicate
    seed=load_seed(Path(__file__).resolve().parents[1]/"seeds/oob_seed01")
    response={
      "prefix":'#include <stdio.h>\n#include <stdlib.h>\nvoid fill_table(int *p,int n);\nvoid log_oob(const char *msg);',
      "stubs":'void fill_table(int *p,int n) { for(int i=0;i<n;i++) p[i]=i+1; }\nvoid log_oob(const char *msg) {(void)msg;}',
      "driver_main":'int main(int argc,char **argv){int r=read_slot(atoi(argv[1])); printf("VR_RET=%d\\n",r); return 0;}',
      "trigger_args":["8"],"benign_args":[["2"]],"target_expr":"table[idx]","assumptions":[]}
    pair=assemble(seed,response)
    assert check_harness(pair,seed)
    obs=observe(seed,pair)
    assert (obs["before"],obs["after"])==("confirmed_trigger","guarded_on_input")
    execution={"trigger_args":["8"],"benign_args":[["2"]]}
    before=tmp_path/"before.c"; before.write_text(pair["before"])
    after=tmp_path/"after.c"; after.write_text(pair["after"])
    b=adjudicate("before",before,execution,"read_slot",family="oob")
    a=adjudicate("after",after,execution,"read_slot",family="oob")
    assert (b["dynamic_verdict"],b["static_expectation"],b["mechanical_axis"])==(
            "confirmed_trigger","alert","direct_oob_index"),b
    assert (a["dynamic_verdict"],a["static_expectation"],a["mechanical_axis"])==(
            "verified_guarded","quiet","early_return_bounds_guard"),a


def test_holdout_manifest_and_clang_spans():
    from varyroot_v2.stage_c.packager import verify_holdout_dir
    from varyroot_v2.stage_b.proofs import get_proof
    root=Path(__file__).parent/"fixtures/oob_holdout"
    _,manifest=verify_holdout_dir(root)
    assert len(manifest["cases"])==6
    proof=get_proof("oob")
    for case in manifest["cases"]:
        path=root/case["source_relpath"]
        source=path.read_text()
        fn=proof._function(dump_ast_json(path),case["target_function"])
        spans=[{"begin":list(a),"end":list(b)}
               for sink in proof.find_sinks(fn,source)
               for a,b in [proof._span(sink,source)]]
        assert case["target_sink_spans"][0] in spans


@pytest.mark.parametrize(("body","params","setup"),[
    ("if (n > sizeof(dst)) { return -1; } memcpy(dst,src,n); return dst[0];",
     "size_t n","char dst[16]={0}; char src[4]={1};"),
    ("if (n > sizeof(dst)) { return -1; } memset(dst,1,n); return dst[0];",
     "size_t n","char *dst=malloc(4);"),
    ("if (n > 16) { return -1; } dst=malloc(4); memset(dst,1,n); return 0;",
     "size_t n","char *dst=malloc(16);"),
    ("if (n > 16) { return -1; } src += 60; memcpy(dst,src,n); return 0;",
     "size_t n","char dst[16]={0}; char *src=malloc(64);"),
    ("if (n > 16) { return -1; } memcpy(dst,src,n); return 0;",
     "size_t n","char dst[16]={0}; char *src=malloc(64);"),
    ("{ char dst[16]={0}; } if (n > 16) { return -1; } memset(dst,1,n); return 0;",
     "size_t n","char dst[4]={0};"),
    ("if (n > 4) { return -1; } memset(dst,1,n); dst=malloc(4); return 0;",
     "size_t n","char *dst=0;"),
    ("if (idx < 0 || idx >= 8) { return -1; } idx += 10; return buf[idx];",
     "int idx","int buf[8]={1,2,3,4,5,6,7,8};"),
])
def test_more_unsound_shapes_rejected(tmp_path,body,params,setup):
    kind,_,_=judge(tmp_path,body,params=params,setup=setup)
    assert kind=="outside_narrow_whitelist"


def test_bitmask_does_not_get_guarded_verdict(tmp_path):
    result=dynamic(tmp_path,"idx &= 7; return buf[idx];",8,2)
    assert result["static_expectation"]=="undetermined"
    assert result["dynamic_verdict"]=="unobserved_or_invalid"



def test_constant_heap_capacity_guard(tmp_path):
    kind,axis,sinks=judge(tmp_path,
        "if (n > 16) { return -1; } memset(dst,1,n); return 0;",
        params="size_t n",setup="char *dst=malloc(16);")
    assert len(sinks)==1
    assert (kind,axis)==("narrow_ast_early_return_bounds_guard","early_return_bounds_guard")


def test_heap_address_escape_rejected(tmp_path):
    kind,_,_=judge(tmp_path,
        "if (n > 16) { return -1; } *pp=small; memset(dst,1,n); return 0;",
        params="size_t n",
        setup="char *dst=malloc(16); char small[4]={0}; char **pp=&dst;")
    assert kind=="outside_narrow_whitelist"


@pytest.mark.parametrize("setup",[
    "char *dst=malloc(sizeof(char)*16);",
    "char *dst=calloc(16,sizeof(char));",
    "int *dst=malloc(sizeof(int)*8);",
])
def test_sizeof_type_heap_capacity(tmp_path,setup):
    cap=32 if "int *" in setup else 16
    kind,axis,sinks=judge(tmp_path,
        f"if (n > {cap}) {{ return -1; }} memset(dst,1,n); return 0;",
        params="size_t n",setup=setup)
    assert len(sinks)==1
    assert (kind,axis)==("narrow_ast_early_return_bounds_guard","early_return_bounds_guard")


def test_sizeof_array_element_guard(tmp_path):
    kind,axis,sinks=judge(tmp_path,
        "if (idx < 0 || idx >= sizeof(buf)/sizeof(buf[0])) { return -1; } return buf[idx];")
    assert len(sinks)==1
    assert (kind,axis)==("narrow_ast_early_return_bounds_guard","early_return_bounds_guard")



def test_shadowed_index_rejected(tmp_path):
    kind,_,_=judge(tmp_path,
        "if (idx < 0 || idx >= 8) { return -1; } { int idx=100; return buf[idx]; }")
    assert kind=="outside_narrow_whitelist"

def _dynamic_loop(tmp_path, guard, *, static=False):
    from varyroot_v2.stage_b.adjudicator import adjudicate
    qualifier="static " if static else ""
    source=("#include <stdlib.h>\n#include <stdio.h>\n"
            +qualifier+"int case_loop(int n) { int buf[8]={1,2,3,4,5,6,7,8}; "
            "int sum=0; for (int i=0; i<n; i++) { if ("+guard+
            ") { break; } sum+=buf[i]; } return sum; }\n"
            "int main(int argc,char **argv) { printf(\"VR_RET=%d\\n\","
            "case_loop(atoi(argv[1]))); return 0; }\n")
    path=tmp_path/"witness.c"
    path.write_text(source)
    return adjudicate("oob",path,{"trigger_args":["12"],"benign_args":[["3"]]},
                      "case_loop",family="oob")


def test_static_bounded_loop_dynamic(tmp_path):
    result=_dynamic_loop(tmp_path,"i >= 8",static=True)
    assert (result["dynamic_verdict"],result["static_expectation"],result["proof_kind"])==(
        "verified_guarded","quiet","narrow_ast_bounded_loop_index"),result


@pytest.mark.parametrize("guard",["i == 8","i > 7"])
def test_equivalent_loop_breaks_dynamic(tmp_path,guard):
    result=_dynamic_loop(tmp_path,guard)
    assert (result["dynamic_verdict"],result["static_expectation"],result["proof_kind"])==(
        "verified_guarded","quiet","narrow_ast_bounded_loop_index"),result


def test_oob_scaffold_api_card_only(tmp_path):
    from varyroot_v2.core.families import FAMILIES
    from varyroot_v2.stage_c.scaffold import render_scaffold
    oob=render_scaffold(tmp_path/"oob",
        {"contract_roles":list(FAMILIES["oob"].contract_hooks)},family="oob")["spec_card"]
    shared_tokens=("bindingset[param]","anc.getAChild*() = e",
                   "SizeofExprOperator.getExprOperand()")
    for token in ("ArrayType.getArraySize()","ArrayExpr.getArrayOffset()",
                  "ensuresLt","ForStmt.getInitialization()","BitwiseAndExpr",
                  "Expr.getValue().toInt()",*shared_tokens):
        assert token in oob
    for family in ("npd","uaf_df"):
        card=render_scaffold(tmp_path/family,
            {"contract_roles":list(FAMILIES[family].contract_hooks)},
            family=family)["spec_card"]
        for token in shared_tokens:
            assert token in card
        assert "ArrayType.getArraySize()" not in card
        assert "ForStmt.getInitialization()" not in card
        assert "BitwiseAndExpr" not in card


def test_dynamic_const_oob_index(tmp_path):
    result=dynamic(tmp_path,
        "if (idx == 0) { return buf[0]; }\nreturn buf[8];",1,0)
    assert (result["dynamic_verdict"],result["sink_match"],
            result["static_expectation"],result["proof_kind"],
            result["mechanical_axis"])==(
            "confirmed_trigger",True,"alert","sanitizer_sink_match",
            "const_oob_index"),result


def test_dynamic_const_pos_unknown_copy(tmp_path):
    from varyroot_v2.stage_b.adjudicator import adjudicate
    source=("#include <stdlib.h>\n#include <stdio.h>\n#include <string.h>\n"
            "int copy_const(char *dst, const char *src, int flag) {\n"
            "if (flag <= 0) { return -1; }\n"
            "memcpy(dst, src, 4);\n"
            "return dst[0];\n"
            "}\n"
            "int main(int argc, char **argv) {\n"
            "char dst[16] = {0}; char src[64] = {1};\n"
            "int r = copy_const(dst, src, atoi(argv[1]));\n"
            "printf(\"VR_RET=%d\\n\", r); return 0;\n"
            "}\n")
    path=tmp_path/"witness.c"
    path.write_text(source)
    result=adjudicate("oob",path,{"trigger_args":["0"],"benign_args":[["1"]]},
                      "copy_const",family="oob")
    assert (result["dynamic_verdict"],result["static_expectation"],
            result["proof_kind"],result["mechanical_axis"])==(
            "verified_guarded","quiet","narrow_ast_const_pos_unknown_copy",
            "const_pos_unknown_copy"),result


@pytest.mark.parametrize(("params","setup","body"),[
    ("char *dst, const char *src","",
     "memcpy(dst, src, -1); return 0;"),
    ("char *dst, const char *src, int len","",
     "memcpy(dst, src, len); return 0;"),
])
def test_unknown_copy_negative_or_variable_length_not_proved(tmp_path,params,setup,body):
    kind,axis,sinks=judge(tmp_path,body,params=params,setup=setup)
    assert len(sinks)==1
    assert (kind,axis)==("outside_narrow_whitelist","neg_size_arg_copy")


@pytest.mark.parametrize(("params","setup","body"),[
    ("const char *src","char dst[16]={0};",
     "memcpy(dst, src, 4); return 0;"),
    ("char *dst","char src[2]={1};",
     "memcpy(dst, src, 4); return 0;"),
    ("char *dst, const char *src","char small[2]={0};",
     "dst=small; memcpy(dst, src, 4); return 0;"),
])
def test_const_pos_unknown_copy_unsound_shapes_rejected(tmp_path,params,setup,body):
    from varyroot_v2.stage_b.proofs import get_proof
    source=("#include <stdlib.h>\n#include <string.h>\n"
            "int target("+params+") { "+setup+" "+body+" }\n")
    path=tmp_path/"witness.c"
    path.write_text(source)
    proof=get_proof("oob")
    fn=proof._function(dump_ast_json(path),"target")
    call=next(n for n in proof._walk(fn) if proof._call_name(n)=="memcpy")
    assert call not in proof.find_sinks(fn,source)
    assert proof._static_proof(fn,call,source,"c")=="outside_narrow_whitelist"
