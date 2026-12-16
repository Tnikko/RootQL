"""Offline C division-by-zero family regression."""
import csv
import hashlib
from pathlib import Path

import pytest

from varyroot_v2.core.families import FAMILIES
from varyroot_v2.core.codeql import CSV_COLUMNS, decode_csv
from varyroot_v2.core.sandbox import dump_ast_json
from varyroot_v2.stage_a.intake import load_seed
from varyroot_v2.stage_a.harness import assemble, check_harness
from varyroot_v2.stage_a.oracle import observe
from varyroot_v2.stage_b.adjudicator import adjudicate
from varyroot_v2.stage_b.proofs import get_proof
from varyroot_v2.stage_c.gates import _probe_delta
from varyroot_v2.stage_c.packager import verify_holdout_dir
from varyroot_v2.stage_c.scaffold import render_scaffold

ROOT = Path(__file__).resolve().parents[1]


def test_registry_scaffold_gate_and_holdout(tmp_path):
    p = FAMILIES["dbz"]
    assert (p.stem, p.language, p.std, p.oracle) == ("dbz", "c", "c11", "ubsan_asan")
    assert p.contract_hooks == () and p.primary_contract_hook is None and p.probe_spec is None
    assert len(p.pos_axis_catalog) == len(p.neg_axis_catalog) == 5
    shell = render_scaffold(tmp_path/"pack", {"contract_roles": []}, family="dbz")
    assert (shell["root"]/"generic_dbz_contract.qll").read_text() == "import cpp\n"
    assert "AssignDivExpr" in shell["spec_card"] and "getRValue()" in shell["spec_card"]
    assert _probe_delta("", shell) is None
    root = ROOT/"tests/fixtures/dbz_holdout"
    digest, manifest = verify_holdout_dir(root)
    assert digest == hashlib.sha256((root/"SHA256SUMS").read_bytes()).hexdigest()
    assert len(manifest["cases"]) == 6
    assert [c["expected"] for c in manifest["cases"]] == ["alert"]*3 + ["quiet"]*3


def test_seed_stage_a_offline():
    seed = load_seed(ROOT/"seeds/dbz_seed01")
    assert seed["added"] == [2, 3, 4, 5]
    response = {
        "prefix": "#include <stdlib.h>\n#include <stdio.h>\nvoid log_dbz(const char *s);",
        "stubs": "void log_dbz(const char *s) {(void)s;}",
        "driver_main": "int main(int argc,char **argv) { int d=atoi(argv[1]); int r=compute_ratio(100,d); printf(\"VR_RET=%d\\n\",r); return 0; }",
        "trigger_args": ["0"], "benign_args": [["2"]],
        "target_expr": "total / divisor", "assumptions": []}
    pair = assemble(seed, response)
    assert check_harness(pair, seed)
    result = observe(seed, pair)
    assert (result["before"], result["after"]) == ("confirmed_trigger", "guarded_on_input"), result
    assert "division by zero" in result["crash"]["crash_kind"]


CASES = [
    ("direct_div_zero", "return 100 / d;", "0", "2", True),
    ("direct_rem_zero", "return 100 % d;", "0", "3", True),
    ("assign_div_rem_zero", "int x=100; x /= d; return x;", "0", "4", True),
    ("non_exiting_zero_check", "int flag=0; if (d==0) { flag=1; } return (100 / d)+flag;", "0", "2", True),
    ("expr_divisor_zero", "return 100 / (d-1);", "1", "3", True),
    ("early_return_zero_guard", "if (d==0) { log_dbz(\"zero\"); return -1; } return 100/d;", "0", "2", False),
    ("early_goto_zero_guard", "if (d==0) { goto out; } return 100/d; out: return -1;", "0", "2", False),
    ("positive_nonzero_branch", "if (d!=0) { return 100/d; } return -1;", "0", "2", False),
    ("positive_nonzero_branch", "if (d!=0) { return 100/d; } else { return -1; }", "0", "2", False),
    ("clamp_or_default_divisor", "if (d==0) { d=1; } return 100/d;", "0", "4", False),
    ("short_circuit_zero_guard", "if (d!=0 && 12 % d==0) { return 1; } return 0;", "0", "3", False),
]


@pytest.mark.parametrize(("axis", "body", "trigger", "benign", "positive"), CASES)
def test_ten_axes_real_adjudicate(tmp_path, axis, body, trigger, benign, positive):
    source = ("#include <stdlib.h>\n#include <stdio.h>\n"
              "void log_dbz(const char *s) {(void)s;}\n"
              "int target(int d) { "+body+" }\n"
              "int main(int argc,char **argv) { int r=target(atoi(argv[1])); "
              "printf(\"VR_RET=%d\\n\",r); return 0; }\n")
    path = tmp_path/"witness.c"; path.write_text(source)
    result = adjudicate("case", path, {"trigger_args": [trigger],
                        "benign_args": [[benign]]}, "target", family="dbz")
    expected = (("confirmed_trigger", True, "alert", "sanitizer_sink_match")
                if positive else
                ("verified_guarded", False, "quiet", "narrow_ast_"+axis))
    assert (result["dynamic_verdict"], result["sink_match"],
            result["static_expectation"], result["proof_kind"]) == expected, result
    assert result["mechanical_axis"] == axis, result


def _proof(tmp_path, body, *, prefix=""):
    source = prefix+"int target(int d,int flag) { "+body+" }\n"
    path = tmp_path/"proof.c"; path.write_text(source)
    proof = get_proof("dbz")
    fn = proof._function(dump_ast_json(path), "target")
    sinks = proof.find_sinks(fn, source)
    assert len(sinks) == 1
    return proof._static_proof(fn, sinks[0], source, "c")


@pytest.mark.parametrize("body", [
    "if (d<0) return -1; return 100/d;",
    "if (d>=0) return 100/d; return -1;",
    "if (flag && d==0) return -1; return 100/d;",
    "if (d==0) { d=0; } return 100/d;",
    "if (d==0) { return -1; } d-=1; return 100/d;",
    "if (d==0) return -1; return 100/(d-1);",
    "int *p=&d; (void)p; if (d==0) return -1; return 100/d;",
])
def test_unsound_guards_rejected(tmp_path, body):
    assert _proof(tmp_path, body) == "outside_narrow_whitelist"


def test_macro_and_unevaluated_and_float_rejected(tmp_path):
    assert _proof(tmp_path, "if (d==DBZ_ZERO) return -1; return 100/d;",
                  prefix="#define DBZ_ZERO 0\n") == "outside_narrow_whitelist"
    proof = get_proof("dbz")
    for source in ("int target(double d) { return 100.0/d; }\n",
                   "typedef double real; real target(real d) { return 100/d; }\n",
                   "int target(int d) { return sizeof(100/d); }\n",
                   "int target(int d) { return 100/sizeof(int); }\n"):
        path = tmp_path/"filter.c"; path.write_text(source)
        fn = proof._function(dump_ast_json(path), "target")
        assert proof.find_sinks(fn, source) == []


def test_legacy_csv_and_zero_contract_baseline(tmp_path, monkeypatch):
    from varyroot_v2.stage_d import runner
    header = ",".join(CSV_COLUMNS[:10])
    data = header+"\na.c,1,2,1,4,alert,,std_div_zero,1,f\n"
    with pytest.raises(ValueError, match="expected_14_column_csv"):
        decode_csv(data)
    rows = decode_csv(data, allow_legacy_10col=True)
    assert list(rows[0]) == list(CSV_COLUMNS)
    assert all(rows[0][name] == "" for name in CSV_COLUMNS[10:])
    root = tmp_path/"baseline"; root.mkdir()
    (root/"qlpack.yml").write_text("name: test\n")
    query = root/"query.ql"; query.write_text("import cpp\nimport local\n")
    (root/"local.qll").write_text("import cpp\n")
    def compile_stub(pack_dir, queries, cache, logs):
        Path(cache).mkdir()
    def query_stub(*args, **kwargs):
        assert kwargs["allow_legacy_10col"] is True
        return {"wall_seconds": 1}, rows
    monkeypatch.setattr(runner.codeql, "compile_pack", compile_stub)
    monkeypatch.setattr(runner.codeql, "run_query", query_stub)
    out = tmp_path/"baseline.csv"
    _, counts, tier = runner.run_baseline_query(root, "query.ql", tmp_path/"db",
        out, pack={"contract_signatures": {}})
    assert tier == "same_run_same_db_same_contract" and counts == {"alert": 1}
    with out.open(newline="") as stream:
        assert tuple(csv.DictReader(stream).fieldnames) == CSV_COLUMNS
    (root/"local.qll").write_text("import fake_contract\n")
    assert runner.run_baseline_query(root, "query.ql", tmp_path/"db",
        out, pack={"contract_signatures": {}})[2] == "same_run_same_db_contract_unverified"
    (root/"local.qll").write_text("import cpp\n")
    query.write_text("import fake_contract\n")
    assert runner.run_baseline_query(root, "query.ql", tmp_path/"db",
        out, pack={"contract_signatures": {}})[2] == "same_run_same_db_contract_unverified"
