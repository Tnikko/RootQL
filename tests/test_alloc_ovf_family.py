"""Offline C allocation-size overflow family regression tests."""
from pathlib import Path
import pytest

from varyroot_v2.core.families import FAMILIES
from varyroot_v2.core.sandbox import dump_ast_json, toolchain_metadata
from varyroot_v2.stage_a.intake import load_seed
from varyroot_v2.stage_a.harness import assemble, check_harness
from varyroot_v2.stage_a.oracle import observe
from varyroot_v2.stage_b.adjudicator import adjudicate
from varyroot_v2.stage_b.proofs import get_proof
from varyroot_v2.stage_c.intake import _STANDARD
from varyroot_v2.stage_c.packager import verify_holdout_dir
from varyroot_v2.stage_c.scaffold import render_scaffold

ROOT=Path(__file__).resolve().parents[1]
TRIGGER_MUL="2305843009213693953"
TRIGGER_ADD="18446744073709551605"


def test_registry_scaffold_and_flags(tmp_path):
    p=FAMILIES["alloc_ovf"]
    assert (p.family,p.stem,p.language,p.std,p.oracle)==(
        "alloc_ovf","allocovf","c","c11","ubsan_asan")
    assert p.sanitizer_flags==(
        "-fno-sanitize-recover=unsigned-integer-overflow",
        "-fsanitize=address,undefined,unsigned-integer-overflow")
    assert all(FAMILIES[name].sanitizer_flags==("-fsanitize=address,undefined",)
               for name in ("npd","uaf_df","oob"))
    assert p.contract_hooks==("customAllocCall","customSafeAllocCall")
    assert p.declared_slots==("std_alloc_mul_ovf","std_alloc_add_ovf",
                              "std_alloc_narrow_ovf","contract_alloc_ovf")
    assert len(p.pos_axis_catalog)==5 and len(p.neg_axis_catalog)==6
    assert "unit_factor_mul" in p.neg_axis_catalog
    assert p.probe_spec["overlay_hook"]=="customAllocCall"
    assert p.probe_spec["sink_text"] in p.probe_spec["source"].splitlines()[p.probe_spec["sink_line"]-1]
    shell=render_scaffold(tmp_path/"pack",{"contract_roles":list(p.contract_hooks)},
                          family="alloc_ovf")
    assert (tmp_path/"pack"/"generic_allocovf_contract.qll").is_file()
    assert "CodeQL int is signed 32-bit" in shell["spec_card"]
    assert "customSafeAllocCall(call)" in shell["spec_card"]
    assert {"__builtin_mul_overflow","__builtin_add_overflow",
            "reallocarray","strtoull"} <= _STANDARD


def test_seed_stage_a_offline(tmp_path):
    seed=load_seed(ROOT/"seeds/alloc_ovf_seed01")
    assert seed["added"]==[2,3,4,5]
    response={
        "prefix":"#include <stddef.h>\n#include <stdint.h>\n#include <stdlib.h>\n#include <stdio.h>\nvoid init_items(void *p,size_t n);\nvoid log_ovf(const char *s);",
        "stubs":"void init_items(void *p,size_t n) {(void)p;(void)n;}\nvoid log_ovf(const char *s) {(void)s;}",
        "driver_main":"int main(int argc,char **argv) { size_t n=(size_t)strtoull(argv[1],NULL,10); int r=alloc_items(n); printf(\"VR_RET=%d\\n\",r); return 0; }",
        "trigger_args":[TRIGGER_MUL],"benign_args":[["4"]],
        "target_expr":"malloc(count * 16)","assumptions":[]}
    pair=assemble(seed,response)
    assert check_harness(pair,seed)
    observed=observe(seed,pair)
    assert (observed["before"],observed["after"])==(
        "confirmed_trigger","guarded_on_input"),observed
    assert "unsigned integer overflow" in observed["crash"]["crash_kind"]
    path=tmp_path/"harness_after.c";path.write_text(pair["after"])
    meta=toolchain_metadata(path,sanitizer_flags=FAMILIES["alloc_ovf"].sanitizer_flags)
    assert "-fno-sanitize-recover=unsigned-integer-overflow" in meta["flags"]


def _witness(tmp_path, body, *, narrow=False, trigger=TRIGGER_MUL, benign="4"):
    param="uint32_t n" if narrow else "size_t n"
    arg="(uint32_t)strtoull(argv[1],NULL,10)" if narrow else "(size_t)strtoull(argv[1],NULL,10)"
    source=("#include <stddef.h>\n#include <stdint.h>\n#include <stdlib.h>\n"
            "#include <stdio.h>\n"
            "int target("+param+") { "+body+" }\n"
            "int main(int argc,char **argv) { int r=target("+arg+"); "
            "printf(\"VR_RET=%d\\n\",r); return 0; }\n")
    path=tmp_path/"witness.c";path.write_text(source)
    return adjudicate("case",path,{"trigger_args":[trigger],"benign_args":[[benign]]},
                      "target",family="alloc_ovf")


CASES=[
 ("mul_size_overflow","void *p=malloc(n * 16); if (!p) return -1; free(p); return 0;",False,TRIGGER_MUL,"4",True),
 ("add_size_overflow","void *p=malloc(n + 16); if (!p) return -1; free(p); return 0;",False,TRIGGER_ADD,"16",True),
 ("non_exiting_ovf_check","if (n > SIZE_MAX / 16) { int flag=1; (void)flag; } void *p=malloc(n * 16); if (!p) return -1; free(p); return 0;",False,TRIGGER_MUL,"4",True),
 ("narrow_type_trunc_alloc","void *p=malloc(n * 16u); if (!p) return -1; free(p); return 0;",True,"268435457","4",True),
 ("realloc_size_overflow","void *base=malloc(32); if (!base) return -1; void *p=realloc(base,n * 16); if (!p) { free(base); return -1; } free(p); return 0;",False,TRIGGER_MUL,"4",True),
 ("early_return_ovf_guard","if (n > SIZE_MAX / 16) { return -1; } void *p=malloc(n * 16); if (!p) return -1; free(p); return 0;",False,TRIGGER_MUL,"4",False),
 ("early_goto_ovf_guard","if (n > SIZE_MAX / 16) { goto out; } void *p=malloc(n * 16); if (!p) return -1; free(p); return 0; out: return -1;",False,TRIGGER_MUL,"4",False),
 ("positive_bound_branch","if (n <= SIZE_MAX / 16) { void *p=malloc(n * 16); if (!p) return -1; free(p); return 0; } return -1;",False,TRIGGER_MUL,"4",False),
 ("clamp_size_before_alloc","if (n > 64) { n=64; } void *p=malloc(n * 16); if (!p) return -1; free(p); return 0;",False,TRIGGER_MUL,"4",False),
 ("builtin_overflow_check","size_t bytes=0; if (__builtin_mul_overflow(n,16,&bytes)) { return -1; } void *p=malloc(bytes); if (!p) return -1; free(p); return 0;",False,TRIGGER_MUL,"4",False),
 ("unit_factor_mul","if (n == 0) { return -1; } void *p=malloc(n * sizeof(char)); if (!p) return -1; free(p); return 0;",False,"0","16",False),
]


@pytest.mark.parametrize(("axis","body","narrow","trigger","benign","positive"),CASES)
def test_eleven_axes_real_adjudicate(tmp_path,axis,body,narrow,trigger,benign,positive):
    result=_witness(tmp_path,body,narrow=narrow,trigger=trigger,benign=benign)
    expected=(("confirmed_trigger",True,"alert","sanitizer_sink_match")
              if positive else
              ("verified_guarded",False,"quiet","narrow_ast_"+axis))
    assert (result["dynamic_verdict"],result["sink_match"],
            result["static_expectation"],result["proof_kind"])==expected,result
    assert result["mechanical_axis"]==axis,result


def _proof(tmp_path, body, *, prefix=""):
    source=("#include <stddef.h>\n#include <stdint.h>\n#include <stdlib.h>\n"+prefix+
            "int target(size_t n) { "+body+" }\n")
    path=tmp_path/"proof.c";path.write_text(source)
    proof=get_proof("alloc_ovf")
    fn=proof._function(dump_ast_json(path),"target")
    sinks=proof.find_sinks(fn,source)
    assert len(sinks)==1
    return proof._static_proof(fn,sinks[0],source,"c")


def test_struct_size_division_guard(tmp_path):
    source="struct item { unsigned char data[24]; };\n"
    body=("if (n > SIZE_MAX / sizeof(struct item)) { return -1; } "
          "void *p=malloc(n * sizeof(struct item)); if (!p) return -1; free(p); return 0;")
    assert _proof(tmp_path,body,prefix=source)=="narrow_ast_early_return_ovf_guard"


@pytest.mark.parametrize("body",[
    "if (n > SIZE_MAX - 16) { return -1; } void *p=malloc(n * 16); return p != 0;",
    "size_t *escape=&n; (void)escape; if (n > SIZE_MAX / 16) { return -1; } void *p=malloc(n * 16); return p != 0;",
    "if (n > SIZE_MAX / 16 && n == 0) { return -1; } void *p=malloc(n * 16); return p != 0;",
])
def test_unsound_guards_rejected(tmp_path,body):
    assert _proof(tmp_path,body)=="outside_narrow_whitelist"


def test_custom_macro_rejected(tmp_path):
    assert _proof(tmp_path,
        "if (n > SIZE_MAX / 16) { return -1; } void *p=malloc(n * 16); return p != 0;",
        prefix="#define SIZE_MAX 18446744073709551615UL\n")=="outside_narrow_whitelist"


def test_holdout_locked():
    root=ROOT/"tests/fixtures/alloc_ovf_holdout"
    digest,manifest=verify_holdout_dir(root)
    assert len(digest)==64
    assert len(manifest["cases"])==6
    assert [c["expected"] for c in manifest["cases"]].count("alert")==3
    assert [c["expected"] for c in manifest["cases"]].count("quiet")==3

def _boundary_witness(tmp_path, body, *, param="size_t n", prefix=""):
    source=("#include <stddef.h>\n#include <stdint.h>\n#include <stdlib.h>\n"
            "#include <stdio.h>\n"+prefix+
            "int target("+param+") { "+body+" }\n"
            "int main(int argc,char **argv) { int r=target(("+
            ("uint64_t" if param.startswith("uint64_t") else "size_t")+
            ")strtoull(argv[1],NULL,10)); printf(\"VR_RET=%d\\n\",r); return 0; }\n")
    path=tmp_path/"boundary.c";path.write_text(source)
    return adjudicate("boundary",path,
                      {"trigger_args":[TRIGGER_MUL],"benign_args":[["4"]]},
                      "target",family="alloc_ovf")


def test_logged_early_return_guard(tmp_path):
    result=_boundary_witness(tmp_path,
        'if (n > SIZE_MAX / 16) { log_ovf("ovf"); return -1; } '
        'void *p=malloc(n * 16); if (!p) return -1; free(p); return 0;',
        prefix='static void log_ovf(const char *s) { (void)s; }\n')
    assert (result["dynamic_verdict"],result["static_expectation"],
            result["proof_kind"])==(
        "verified_guarded","quiet","narrow_ast_early_return_ovf_guard"),result


def test_positive_branch_with_else(tmp_path):
    result=_boundary_witness(tmp_path,
        "if (n <= SIZE_MAX / 16) { void *p=malloc(n * 16); "
        "if (!p) return -1; free(p); return 0; } else { return -1; }")
    assert (result["dynamic_verdict"],result["static_expectation"],
            result["proof_kind"])==(
        "verified_guarded","quiet","narrow_ast_positive_bound_branch"),result


def test_uint64_division_guard(tmp_path):
    result=_boundary_witness(tmp_path,
        "if (n > SIZE_MAX / 16) { return -1; } "
        "void *p=malloc(n * 16); if (!p) return -1; free(p); return 0;",
        param="uint64_t n")
    assert (result["dynamic_verdict"],result["static_expectation"],
            result["proof_kind"])==(
        "verified_guarded","quiet","narrow_ast_early_return_ovf_guard"),result


def test_negated_builtin_early_return_rejected(tmp_path):
    body=("size_t bytes=0; "
          "if (!__builtin_mul_overflow(n,16,&bytes)) { return 0; } "
          "void *p=malloc(bytes); return p != 0;")
    assert _proof(tmp_path,body)=="outside_narrow_whitelist"

@pytest.mark.parametrize("ids",[["H1@v1"],["H1@v1","H2@v1","H3@v1"]])
def test_prediction_ids_diagnostic_and_positive_guidance(tmp_path,ids):
    from varyroot_v2.stage_b.witness_gen import generate_and_preregister
    guidance=FAMILIES["alloc_ovf"].witness_prompt_guidance
    assert "positive_bound_branch" in guidance
    assert "positive upper-bound condition" in guidance
    assert "allocation and cleanup inside that branch" in guidance
    assert "out-of-range path a direct exit" in guidance
    source=("#include <stddef.h>\n#include <stdlib.h>\n"
            "int case_a(size_t n) {\n"
            "  void *p = malloc(n * 16);\n"
            "  if (!p) return -1;\n"
            "  free(p);\n"
            "  return 0;\n"
            "}\n"
            "int main(void) {\n"
            "  return case_a(4); /* VR_RET=0 */\n"
            "}\n")
    versions=[{"id":ident,"sha256":"sha"+str(i),"scope":"C Alloc-Ovf",
               "clauses":[{"clause_id":"c"+str(i),"text":"sample"}]}
              for i,ident in enumerate(("H1@v1","H2@v1"),1)]
    witness={"id":"a","scenario_tag":"prediction_ids","source":source,
             "execution":{"mode":"argv","target_op":"case_a","oracle":"ubsan_asan",
                          "trigger_args":["4"],"benign_args":[["2"]]},
             "predictions":[{"hypothesis_id":ident} for ident in ids],
             "model_hints":{}}
    class Client:
        def __init__(self):
            self.blind_calls=0
        def ask(self,messages,*,max_tokens):
            prompt=messages[0]["content"]
            if "witnesses:" in prompt:
                return {"witnesses":[witness,{**witness,"id":"b",
                                            "scenario_tag":"prediction_ids_b",
                                            "source":source.replace("case_a","case_b"),
                                            "execution":{**witness["execution"],"target_op":"case_b"}}]}
            self.blind_calls+=1
            return {"cited_clause_id":"c1" if '"clause_id": "c1"' in prompt else "c2",
                    "verdict":"safe" if '"clause_id": "c1"' in prompt else "vulnerable"}
    seed={"family":"alloc_ovf","assumptions":[],
          "harness_before":"","harness_after":""}
    client=Client()
    prereg=generate_and_preregister(client,1,tmp_path,versions,
                                    {"H1@v1","H2@v1"},seed,set(),set(),1024)
    assert client.blind_calls==4
    assert {p["hypothesis_id"] for p in prereg["witnesses"][0]["predictions"]}=={"H1@v1","H2@v1"}
    assert {p["verdict"] for p in prereg["witnesses"][0]["predictions"]}=={"safe","vulnerable"}
    assert all(p["hypothesis_sha256"] in {"sha1","sha2"}
               for w in prereg["witnesses"] for p in w["predictions"])



@pytest.mark.parametrize("body",[
    "void *p=malloc(n * 1); return p != 0;",
    "void *p=malloc(n * sizeof(uint8_t)); return p != 0;",
])
def test_unit_factor_mul_ast_accepts_unit_sizes(tmp_path,body):
    assert _proof(tmp_path,body)=="narrow_ast_unit_factor_mul"


@pytest.mark.parametrize("body",[
    "void *p=malloc(n * sizeof(int)); return p != 0;",
    "void *p=malloc(n * 2); return p != 0;",
    "void *p=malloc(n + 1); return p != 0;",
    "void *p=malloc((uint16_t)(n * sizeof(char))); return p != 0;",
    "void *p=malloc(((uint16_t)n) * sizeof(char)); return p != 0;",
])
def test_unit_factor_mul_ast_rejects_nonunit_or_narrowed(tmp_path,body):
    assert _proof(tmp_path,body)=="outside_narrow_whitelist"
