"""Offline C format-string family regression."""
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
from varyroot_v2.stage_c.intake import _STANDARD
from varyroot_v2.stage_c.packager import verify_holdout_dir
from varyroot_v2.stage_c.scaffold import render_scaffold

ROOT = Path(__file__).resolve().parents[1]
TRIGGER = "%s%s%s%s%s%s%s%s"


def test_registry_scaffold_and_holdout(tmp_path):
    p = FAMILIES["fmtstr"]
    assert (p.family,p.stem,p.language,p.std,p.oracle)==(
        "fmtstr","fmtstr","c","c11","ubsan_asan")
    assert p.sanitizer_flags==("-fno-optimize-sibling-calls",
                               "-fsanitize=address,undefined")
    assert all("-fno-optimize-sibling-calls" not in FAMILIES[name].sanitizer_flags
               for name in ("npd","uaf_df","oob","alloc_ovf","dbz"))
    assert p.contract_hooks==("customFormatCall","customFormatWrapperParam",
                              "customSafeFormatTransform")
    assert p.declared_slots==("std_fmt_printf","std_fmt_buffer","contract_fmt_call")
    assert len(p.pos_axis_catalog)==len(p.neg_axis_catalog)==5
    assert p.probe_spec["overlay_hook"]=="customFormatCall"
    assert p.probe_spec["sink_text"] in p.probe_spec["source"].splitlines()[p.probe_spec["sink_line"]-1]
    shell=render_scaffold(tmp_path/"pack",{"contract_roles":list(p.contract_hooks)},family="fmtstr")
    contract=(shell["root"]/"generic_fmtstr_contract.qll").read_text()
    assert all("predicate "+name in contract for name in p.contract_hooks)
    assert all(name in shell["spec_card"] for name in (*p.contract_hooks,"CharLiteral","37"))
    assert {"sprintf","vsnprintf","vprintf","vfprintf","vsprintf","strchr","stderr","stdout"}<=_STANDARD
    root=ROOT/"tests/fixtures/fmtstr_holdout"
    digest,manifest=verify_holdout_dir(root)
    assert digest==hashlib.sha256((root/"SHA256SUMS").read_bytes()).hexdigest()
    assert len(manifest["cases"])==6
    assert [c["expected"] for c in manifest["cases"]]==["alert"]*3+["quiet"]*3


def test_seed_stage_a_offline(tmp_path):
    seed=load_seed(ROOT/"seeds/fmtstr_seed01")
    assert seed["added"]==[2,3,4,5]
    response={
        "prefix":"#include <stdio.h>\n#include <string.h>\n#include <stddef.h>\nvoid log_fmt(const char *s);",
        "stubs":"void log_fmt(const char *s) {(void)s;}",
        "driver_main":"int main(int argc,char **argv) { char out[128]={0}; const char *msg=argc>1?argv[1]:\"ok\"; int r=format_notice(out,sizeof(out),msg); printf(\"VR_RET=%d\\n\",r); return 0; }",
        "trigger_args":[TRIGGER],"benign_args":[["hello"]],
        "target_expr":"snprintf(out, cap, msg)","assumptions":[]}
    pair=assemble(seed,response)
    assert check_harness(pair,seed)
    result=observe(seed,pair)
    assert (result["before"],result["after"])==(
        "confirmed_trigger","guarded_on_input"),result
    assert result["crash"]["crash_function"]=="format_notice",result
    assert result["crash"]["crash_line"]==pair["before_span"][0]+1,result
    path=tmp_path/"harness_after.c";path.write_text(pair["after"])
    meta=toolchain_metadata(path,sanitizer_flags=FAMILIES["fmtstr"].sanitizer_flags)
    assert "-fno-optimize-sibling-calls" in meta["flags"]


CASES=[
 ("direct_printf_var","return printf(msg);",True),
 ("direct_snprintf_var","char buf[64]; return snprintf(buf,sizeof(buf),msg);",True),
 ("local_copy_fmt","char buf[64]; char fmt[64]; strncpy(fmt,msg,sizeof(fmt)-1); fmt[sizeof(fmt)-1]='\\0'; return snprintf(buf,sizeof(buf),fmt);",True),
 ("non_exiting_percent_check","char buf[64]; int flag=0; if (strchr(msg,'%')) { flag=1; } return snprintf(buf,sizeof(buf),msg)+flag;",True),
 ("conditional_tainted_fmt","char buf[64]; const char *fmt=(msg[0]!='\\0')?msg:\"ok\"; return snprintf(buf,sizeof(buf),fmt);",True),
 ("early_return_percent_guard","char buf[64]; if (strchr(msg,'%')) { log_fmt(\"percent\"); return -1; } return snprintf(buf,sizeof(buf),msg);",False),
 ("early_return_percent_guard","char buf[64];\nif (strchr(msg,'%') != NULL) {\n  return -1;\n}\nreturn snprintf(buf,sizeof(buf),msg);",False),
 ("early_goto_percent_guard","char buf[64];\nif (strchr(msg,'%')) {\n  goto out;\n}\nreturn snprintf(buf,sizeof(buf),msg);\nout: return -1;",False),
 ("positive_safe_fmt_branch","char buf[64];\nif (!strchr(msg,'%')) {\n  return snprintf(buf,sizeof(buf),msg);\n}\nreturn -1;",False),
 ("positive_safe_fmt_branch","char buf[64];\nif (strchr(msg,'%')==NULL) {\n  return snprintf(buf,sizeof(buf),msg);\n} else {\n  return -1;\n}",False),
 ("literal_fmt_fallback_rebind","char buf[64]; const char *fmt=msg;\nif (strchr(msg,'%')) {\n  fmt=\"safe\";\n}\nreturn snprintf(buf,sizeof(buf),fmt);",False),
 ("literal_fmt_fallback_rebind","char buf[64]; const char *fmt=msg;\nif (strchr(fmt,'%')) {\n  fmt=\"safe\";\n}\nreturn snprintf(buf,sizeof(buf),fmt);",False),
 ("const_format_literal","char buf[64]; const char *fmt=\"%s\";\nif (strchr(msg,'%')) {\n  fmt=\"sanitized\";\n}\nreturn snprintf(buf,sizeof(buf),fmt,msg);",False),
]


@pytest.mark.parametrize(("axis","body","positive"),CASES)
def test_real_adjudicate_axes(tmp_path,axis,body,positive):
    source=("#include <stdio.h>\n#include <string.h>\n#include <stddef.h>\n"
            "void log_fmt(const char *s) {(void)s;}\n"
            "int target(const char *msg) { "+body+" }\n"
            "int main(int argc,char **argv) { const char *msg=argc>1?argv[1]:\"ok\"; "
            "int r=target(msg); printf(\"VR_RET=%d\\n\",r); return 0; }\n")
    path=tmp_path/"witness.c";path.write_text(source)
    got=adjudicate("case",path,{"trigger_args":[TRIGGER],
                   "benign_args":[["hello"]]},"target",family="fmtstr")
    expected=(("confirmed_trigger",True,"alert","sanitizer_sink_match")
              if positive else
              ("verified_guarded",False,"quiet","narrow_ast_"+axis))
    assert (got["dynamic_verdict"],got["sink_match"],
            got["static_expectation"],got["proof_kind"])==expected,got
    assert got["mechanical_axis"]==axis,got
    if axis=="direct_printf_var":
        assert got["crash"]["crash_function"]=="target",got
        assert got["crash"]["crash_line"]==5,got


def _proof(tmp_path,body,*,prefix="",param="const char *msg"):
    source=("#include <stdio.h>\n#include <string.h>\n"+prefix+
            "int target("+param+") { char buf[64]; "+body+" }\n")
    path=tmp_path/"proof.c";path.write_text(source)
    proof=get_proof("fmtstr")
    fn=proof._function(dump_ast_json(path),"target")
    sinks=proof.find_sinks(fn,source)
    assert len(sinks)==1
    return proof._static_proof(fn,sinks[0],source,"c")


@pytest.mark.parametrize(("body","param"),[
 ("if (!strchr(msg,'%')) return -1; return snprintf(buf,sizeof(buf),msg);","const char *msg"),
 ("const char *fmt=msg; if (strchr(other,'%')) { fmt=\"safe\"; } return snprintf(buf,sizeof(buf),fmt);","const char *msg,const char *other"),
 ("const char *fmt=\"%s\"; if (flag) fmt=msg; return snprintf(buf,sizeof(buf),fmt,msg);","const char *msg,int flag"),
 ("const char **p=&msg; (void)p; if (strchr(msg,'%')) return -1; return snprintf(buf,sizeof(buf),msg);","const char *msg"),
 ("const char *fmt=msg; const char **p=&fmt; (void)p; if (strchr(msg,'%')) return -1; return snprintf(buf,sizeof(buf),fmt);","const char *msg"),
])
def test_unsound_proofs_rejected(tmp_path,body,param):
    assert _proof(tmp_path,body,param=param)=="outside_narrow_whitelist"


def test_macro_rejected(tmp_path):
    assert _proof(tmp_path,
        "if (strchr(msg,PERCENT)) return -1; return snprintf(buf,sizeof(buf),msg);",
        prefix="#define PERCENT '%'\n")=="outside_narrow_whitelist"


def test_literal_only_ignores_read_comparison(tmp_path):
    assert _proof(tmp_path,
        'const char *fmt="%s"; if (fmt != NULL) { return snprintf(buf,sizeof(buf),fmt,msg); } return -1;'
    )=="narrow_ast_const_format_literal"


def test_literal_only_rejects_increment(tmp_path):
    assert _proof(tmp_path,
        'const char *fmt="%s"; fmt++; return snprintf(buf,sizeof(buf),fmt,msg);'
    )=="outside_narrow_whitelist"
