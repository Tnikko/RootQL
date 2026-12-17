"""Offline C uninitialized-pointer family regression."""
import hashlib
from pathlib import Path
import pytest

from varyroot_v2.core.families import FAMILIES
from varyroot_v2.core.sandbox import dump_ast_json, toolchain_metadata
from varyroot_v2.stage_a.intake import load_seed
from varyroot_v2.stage_a.harness import assemble, check_harness
from varyroot_v2.stage_a.oracle import observe
from varyroot_v2.stage_b.adjudicator import adjudicate
from varyroot_v2.stage_b.proofs import get_proof
from varyroot_v2.stage_c.packager import verify_holdout_dir
from varyroot_v2.stage_c.scaffold import render_scaffold

ROOT=Path(__file__).resolve().parents[1]
HEADER=("#include <stddef.h>\n#include <stdlib.h>\n#include <stdio.h>\n"
        "#include <string.h>\nstruct item { int v; };\n"
        "void log_uninit(const char *s) {(void)s;}\n"
        "static int init_ptr(int ok,struct item **out,struct item *src) {\n"
        "  if (!ok) { return -1; }\n  *out=src;\n  return 0;\n}\n")


def test_registry_scaffold_holdout(tmp_path):
    p=FAMILIES["uninit_ptr"]
    assert (p.stem,p.language,p.std,p.oracle)==("uninitptr","c","c11","ubsan_asan")
    assert p.sanitizer_flags==("-ftrivial-auto-var-init=pattern",
                               "-fno-optimize-sibling-calls",
                               "-fsanitize=address,undefined")
    assert all("-ftrivial-auto-var-init=pattern" not in FAMILIES[name].sanitizer_flags
               for name in ("npd","uaf_df","oob","alloc_ovf","dbz","fmtstr"))
    assert p.contract_hooks==("customFreeCall","customReallocCall")
    assert p.declared_slots==("std_uninit_deref","std_uninit_free",
                              "std_uninit_arg","contract_uninit_free")
    assert len(p.pos_axis_catalog)==5 and len(p.neg_axis_catalog)==6
    assert "assigned_copy_in_branch" in p.neg_axis_catalog
    assert p.probe_spec["overlay_hook"]=="customFreeCall"
    assert p.probe_spec["sink_text"] in p.probe_spec["source"].splitlines()[p.probe_spec["sink_line"]-1]
    shell=render_scaffold(tmp_path/"pack",{"contract_roles":list(p.contract_hooks)},
                          family="uninit_ptr")
    contract=(shell["root"]/"generic_uninitptr_contract.qll").read_text()
    assert all("predicate "+name in contract for name in p.contract_hooks)
    assert "AddressOfExpr" in shell["spec_card"] and "LocalVariable" in shell["spec_card"]
    assert "LocalScopeVariable" in shell["spec_card"] and "getUnconverted()" in shell["spec_card"]
    root=ROOT/"tests/fixtures/uninit_ptr_holdout"
    digest,manifest=verify_holdout_dir(root)
    assert digest==hashlib.sha256((root/"SHA256SUMS").read_bytes()).hexdigest()
    assert len(manifest["cases"])==6
    assert [c["expected"] for c in manifest["cases"]]==["alert"]*3+["quiet"]*3


def test_seed_stage_a_offline(tmp_path):
    seed=load_seed(ROOT/"seeds/uninit_ptr_seed01")
    assert seed["added"]==[7]
    response={
        "prefix":"#include <stdlib.h>\n#include <stdio.h>\nstruct item { int v; };\nstruct item *get_item(void);\nvoid log_uninit(const char *s);",
        "stubs":"struct item *get_item(void) { static struct item x={7}; return &x; }\nvoid log_uninit(const char *s) {(void)s;}",
        "driver_main":"int main(int argc,char **argv) { int flag=argc>1?atoi(argv[1]):1; int r=read_item(flag); printf(\"VR_RET=%d\\n\",r); return 0; }",
        "trigger_args":["0"],"benign_args":[["1"]],
        "target_expr":"p->v","assumptions":[]}
    pair=assemble(seed,response)
    assert check_harness(pair,seed)
    result=observe(seed,pair)
    assert (result["before"],result["after"])==(
        "confirmed_trigger","guarded_on_input"),result
    path=tmp_path/"harness_after.c";path.write_text(pair["after"])
    flags=toolchain_metadata(path,sanitizer_flags=FAMILIES["uninit_ptr"].sanitizer_flags)["flags"]
    assert "-ftrivial-auto-var-init=pattern" in flags
    assert "-fno-optimize-sibling-calls" in flags


CASES=[
 ("conditional_uninit_deref","struct item obj={7}; struct item *p;\nif(flag){p=&obj;}\nreturn p->v;",True),
 ("uninit_ptr_free","int *p;\nif(flag){p=malloc(sizeof(int));if(!p)return -1;*p=7;}\nfree(p);\nreturn 0;",True),
 ("uninit_ptr_lib_arg","const char *s;\nif(flag){s=\"hello\";}\nreturn (int)strlen(s);",True),
 ("non_exiting_uninit_branch","struct item obj={7}; struct item *p; int warn=0;\nif(flag){p=&obj;}else{warn=1;}\nreturn p->v+warn;",True),
 ("uninit_struct_ptr_field","struct holder { struct item *ptr; }; struct item obj={7}; struct holder h;\nif(flag){h.ptr=&obj;}\nreturn h.ptr->v;",True),
 ("early_return_uninit_branch","struct item obj={7}; struct item *p;\nif(flag){p=&obj;}else{log_uninit(\"missing\");return -1;}\nreturn p->v;",False),
 ("early_goto_uninit_branch","struct item obj={7}; struct item *p;\nif(flag){p=&obj;}else{goto out;}\nreturn p->v;\nout:return -1;",False),
 ("both_branches_init","struct item a={7},b={9}; struct item *p;\nif(flag){p=&a;}else{p=&b;}\nreturn p->v;",False),
 ("out_param_helper_init","struct item obj={7}; struct item *p;\nif(init_ptr(flag,&p,&obj)!=0){return -1;}\nreturn p->v;",False),
 ("init_to_null_and_guard","struct item obj={7}; struct item *p=NULL;\nif(flag){p=&obj;}\nif(!p){return -1;}\nreturn p->v;",False),
 ("assigned_copy_in_branch","struct item a={7},b={9}; struct item *p=&a,*q=&b;\nif(!flag){struct item *tmp; tmp=p; p=q; q=tmp;}\nreturn q->v;",False),
]


@pytest.mark.parametrize(("axis","body","positive"),CASES)
def test_eleven_axes_real_adjudicate(tmp_path,axis,body,positive):
    source=(HEADER+"int target(int flag) {\n"+body+"\n}\n"
            "int main(int argc,char **argv) { int flag=argc>1?atoi(argv[1]):1; "
            "int r=target(flag); printf(\"VR_RET=%d\\n\",r); return 0; }\n")
    path=tmp_path/"witness.c";path.write_text(source)
    got=adjudicate("case",path,{"trigger_args":["0"],
                   "benign_args":[["1"]]},"target",family="uninit_ptr")
    expected=(("confirmed_trigger",True,"alert","sanitizer_sink_match")
              if positive else
              ("verified_guarded",False,"quiet","narrow_ast_"+axis))
    assert (got["dynamic_verdict"],got["sink_match"],
            got["static_expectation"],got["proof_kind"])==expected,got
    assert got["mechanical_axis"]==axis,got
    if axis=="uninit_ptr_lib_arg":
        assert got["crash"]["crash_function"]=="target",got


def _proof(tmp_path,body,*,prefix=""):
    source=HEADER+prefix+"int target(int flag) {\n"+body+"\n}\n"
    path=tmp_path/"proof.c";path.write_text(source)
    proof=get_proof("uninit_ptr")
    tree=dump_ast_json(path)
    fn=proof._function(tree,"target")
    sinks=proof.find_sinks(fn,source)
    assert sinks
    return proof._static_proof(fn,sinks[-1],source,"c",tree=tree)


@pytest.mark.parametrize("body",[
 "struct item obj={7}; struct item *p; if(flag){p=&obj;} return p->v;",
 "struct item obj={7}; struct item *p; int warn=0; if(flag){p=&obj;}else{warn=1;} return p->v+warn;",
 "struct item obj={7}; struct item *other; struct item *p; if(flag){p=&obj;}else{p=other;} return p->v;",
 "struct item *p; extern int ext_init(struct item **out); if(ext_init(&p)!=0){return -1;} return p->v;",
 "struct item obj={7}; struct item *p; struct item **escape=&p; (void)escape; if(flag){p=&obj;}else{return -1;} return p->v;",
 "struct item obj={7}; struct item *p; if(flag){p=&obj;}else{return -1;} p++; return p->v;",
 "struct item a={7},b={9}; struct item *p=&a,*q=&b; if(!flag){struct item *tmp; q=tmp; tmp=p;} return q->v;",
 "struct item a={7},b={9}; struct item *p=&a,*q=&b,*tmp; if(!flag){tmp=p;} q=tmp; return q->v;",
 "struct item b={9}; struct item *bad,*q=&b; if(!flag){struct item *tmp; tmp=bad; q=tmp;} return q->v;",
 "struct item a={7},b={9}; struct item *bad,*p=&a,*q=&b; if(!flag){p=bad; struct item *tmp; tmp=p; q=tmp;} return q->v;",
])
def test_unsound_proofs_rejected(tmp_path,body):
    assert _proof(tmp_path,body)=="outside_narrow_whitelist"


def test_macro_rejected(tmp_path):
    assert _proof(tmp_path,
        "struct item obj={7}; struct item *p; if(flag){p=&obj;}else{return BAD;} return p->v;",
        prefix="#define BAD -1\n")=="outside_narrow_whitelist"


def test_helper_success_without_assignment_rejected(tmp_path):
    helper=("static int bad_init(int ok,struct item **out,struct item *src) { "
            "if(ok) return 0; *out=src; return 0; }\n")
    body=("struct item obj={7}; struct item *p; "
          "if(bad_init(flag,&p,&obj)!=0){return -1;} return p->v;")
    assert _proof(tmp_path,body,prefix=helper)=="outside_narrow_whitelist"


def test_assigned_copy_in_branch_top_level_tmp(tmp_path):
    body=("struct item a={7},b={9}; struct item *p=&a,*q=&b,*tmp;\n"
          "if(!flag){tmp=p; q=tmp;}\nreturn q->v;")
    assert _proof(tmp_path,body)=="narrow_ast_assigned_copy_in_branch"


def test_uninit_ptr_init_to_null_without_guard_and_post_guard_renull_rejected(tmp_path):
    for body in (
        "struct item obj={7}; struct item *p=NULL; if(flag){p=&obj;} return p->v;",
        "struct item obj={7}; static struct item *p; if(flag){p=&obj;} return p->v;",
        "struct item obj={7}; struct item *p=NULL; if(flag){p=&obj;} if(!p){return -1;} p=NULL; return p->v;",
        "struct item obj={7}; struct item *p=NULL; if(flag){goto skip;} if(!p){return -1;} skip: return p->v;",
    ):
        assert _proof(tmp_path, body) == "outside_narrow_whitelist", body
    for body in (
        "struct item obj={7}; struct item *p=NULL; if(flag){p=&obj;} if(!p){return -1;} return p->v;",
        "struct item obj={7}; struct item *p=NULL; if(flag){p=&obj;} if(p){return p->v;} return -1;",
    ):
        assert _proof(tmp_path, body) == "narrow_ast_init_to_null_and_guard", body


def test_uninit_ptr_positive_axis_requires_uninit_target_var(tmp_path):
    proof = get_proof("uninit_ptr")
    source = HEADER + "int target(int flag) { int *p=malloc(sizeof(int)); if(!p){return -1;} free(p); return 0; }\n"
    path = tmp_path / "axis.c"; path.write_text(source)
    fn = proof._function(dump_ast_json(path), "target")
    free_sink = next(n for n in proof._walk(fn)
                     if n.get("kind") == "CallExpr" and proof._call_name(n) == "free")
    assert proof._axis(fn, "outside_narrow_whitelist", sinks=[free_sink]) == "unclassified"

    source = (HEADER + "struct holder { struct item *ptr; };\n"
              "int target(int flag) { struct holder h={0}; return h.ptr->v; }\n")
    path.write_text(source)
    fn = proof._function(dump_ast_json(path), "target")
    field_sink = next(n for n in proof._walk(fn)
                      if n.get("kind") == "MemberExpr" and n.get("name") == "v"
                      and n.get("isArrow"))
    assert proof._axis(fn, "outside_narrow_whitelist", sinks=[field_sink]) == "unclassified"
