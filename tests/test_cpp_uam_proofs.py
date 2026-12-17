"""C++17 unique_ptr move proofs against Clang's real AST."""
import hashlib
import json
from pathlib import Path
import pytest
from varyroot_v2.core.families import get_family
from varyroot_v2.core.sandbox import dump_ast_json
from varyroot_v2.stage_a.intake import load_seed
from varyroot_v2.stage_b.proofs import get_proof
from varyroot_v2.stage_c.packager import verify_holdout_dir
from varyroot_v2.stage_c.scaffold import render_scaffold

ROOT = Path(__file__).resolve().parents[1]
HOLDOUT = ROOT / "tests/fixtures/cpp_uam_holdout"


def inspect(path, target):
    proof = get_proof("cpp_uam")
    source = path.read_text()
    fn = proof._function(dump_ast_json(path, language="c++", std="c++17", target_function=target), target)
    sinks = [n for n in proof._walk(fn) if proof._sink(n)]
    return proof, source, fn, sinks


def test_registry_and_scaffold(tmp_path):
    profile = get_family("cpp_uam")
    assert (profile.language, profile.std, profile.oracle) == ("c++", "c++17", "ubsan_asan")
    scaffold = render_scaffold(tmp_path, {"contract_roles": ["customMoveConsumeCall"]}, family="cpp_uam")
    assert "FunctionCall call, int argIndex" in scaffold["contract_file"].read_text()
    assert "std::move" in scaffold["spec_card"]
    assert "dataflow.new.DataFlow" not in scaffold["spec_card"]
    assert "controlflow.Guards" not in scaffold["spec_card"]
    assert "GuardCondition" not in scaffold["spec_card"]
    assert all(term not in scaffold["spec_card"] for term in ("AssignExpr", "ArrayExpr"))
    assert scaffold["probe_spec"]["sink_line"] == 7
    assert scaffold["probe_spec"]["source"].splitlines()[6].strip() == "return p->v;"
    from varyroot_v2.stage_c.gates import _probe_contract
    overlay = _probe_contract(scaffold["contract_roles"], True, scaffold["probe_spec"])
    assert scaffold["probe_spec"]["overlay_body"] in overlay


def test_seed_replay_and_negative_proof(tmp_path):
    seed = load_seed(ROOT / "seeds/cpp_uam_seed01")
    assert seed["language"] == "c++" and seed["meta"]["std"] == "c++17"
    path = tmp_path / "seed.cpp"
    path.write_text("#include <memory>\n#include <utility>\nstruct Packet { int len; };\n"
                    "static void enqueue_packet(std::unique_ptr<Packet>);\n"
                    "static void log_err(const char*);\n" + seed["after"])
    proof, source, fn, sinks = inspect(path, "process_pkt")
    assert len(sinks) == 1
    assert proof._static_proof(fn, sinks[0], source, "c++") == "narrow_ast_uam_early_return"


def test_locked_holdout_and_axes():
    digest, manifest = verify_holdout_dir(HOLDOUT)
    assert len(digest) == 64 and len(manifest["cases"]) == 8
    for case in manifest["cases"]:
        assert case["source_relpath"] == case["case_id"] + ".cpp"
        proof, source, fn, sinks = inspect(HOLDOUT / case["source_relpath"], case["target_function"])
        assert len(sinks) == 1, case["case_id"]
        assert [{"begin": list(proof._span(sinks[0], source)[0]),
                 "end": list(proof._span(sinks[0], source)[1])}] == case["target_sink_spans"]
        result = proof._static_proof(fn, sinks[0], source, "c++")
        assert (result != "outside_narrow_whitelist") == (case["expected"] == "quiet")
        assert proof._axis(fn, result, sinks=sinks) == case["axis"]


@pytest.mark.parametrize("body", [
    "if (flag) { static_take(std::move(p)); } p.reset(); return p->v;",
    "for (int i=0;i<flag;i++) { static_take(std::move(p)); } if (!p) { return -1; } return p->v;",
    "if (flag) { static_take(std::move(p)); } if (!p) { return -1; } static_take(std::move(p)); return p->v;",
    "if (flag) { static_take(std::move(p)); } if (!p) { return -1; } touch(p); return p->v;",
])
def test_fail_closed_examples(tmp_path, body):
    path = tmp_path / "counter.cpp"
    path.write_text("#include <memory>\n#include <utility>\nstruct Obj { int v; };\n"
                    "static void static_take(std::unique_ptr<Obj>);\n"
                    "static void touch(std::unique_ptr<Obj>&);\n"
                    "int target(int flag) { auto p = std::make_unique<Obj>(Obj{1}); " + body + " }\n")
    proof, source, fn, sinks = inspect(path, "target")
    assert len(sinks) == 1
    assert proof._static_proof(fn, sinks[0], source, "c++") == "outside_narrow_whitelist"


def test_non_exiting_check_axis(tmp_path):
    path = tmp_path / "nonexit.cpp"
    path.write_text("#include <memory>\nstruct Obj { int v; };\n"
                    "static void log_err() {}\n"
                    "int eval_nonexit() { auto p = std::make_unique<Obj>(Obj{1}); "
                    "if (!p) { log_err(); } return p->v; }\n")
    proof, source, fn, sinks = inspect(path, "eval_nonexit")
    assert len(sinks) == 1
    result = proof._static_proof(fn, sinks[0], source, "c++")
    assert result == "outside_narrow_whitelist"
    assert proof._axis(fn, result, sinks=sinks) == "non_exiting_null_check"


def test_nullable_parameter_cannot_claim_reinit_proof(tmp_path):
    path = tmp_path / "nullable.cpp"
    path.write_text("#include <memory>\n#include <utility>\nstruct Obj { int v; };\n"
                    "static void static_take(std::unique_ptr<Obj> x) { (void)x; }\n"
                    "int eval_nullable(std::unique_ptr<Obj> p, int flag) { "
                    "if (flag) { static_take(std::move(p)); p.reset(new Obj{2}); } "
                    "return p->v; }\n")
    proof, source, fn, sinks = inspect(path, "eval_nullable")
    assert len(sinks) == 1
    assert proof._static_proof(fn, sinks[0], source, "c++") == "outside_narrow_whitelist"


def test_stage_c_intake_excludes_cpp_primitives_and_short_names(tmp_path, monkeypatch):
    from varyroot_v2.stage_c import intake
    root = tmp_path / "bundle"
    root.mkdir()
    source = "int eval() { Obj p(new Obj{}); auto q(std::move(p)); p.get(); p.reset(new Obj{}); return 0; }\n"
    observations = []
    for ident, expectation in (("a", "alert"), ("b", "quiet")):
        (root / (ident + ".cpp")).write_text(source)
        observations.append({"witness_id": ident, "source_relpath": ident + ".cpp",
                             "target_function": "eval", "target_sink_spans": [
                                 {"begin": [1, 1], "end": [1, 2]}],
                             "static_expectation": expectation,
                             "source_sha256": hashlib.sha256(source.encode()).hexdigest()})
    winner={"id":"H1@v1","scope":"C++ Use After Move",
            "clauses":[{"clause_id":"c1","text":"rule"}]}
    winner["sha256"]=hashlib.sha256(json.dumps(winner,sort_keys=True,separators=(",",":"),
                                      ensure_ascii=False).encode("utf-8")).hexdigest()
    bundle = {"seed_id": "cpp", "family": "cpp_uam", "language": "c++", "std": "c++17",
              "status": "calibrated", "hypotheses_and_predictions": {
                  "versions": [{"id": "S0@v1"},winner],"alive_ids":[winner["id"]]},
              "dynamic_observations": observations,
              "static_proofs_and_split": {"s_star": {"contract_roles": ["customMoveConsumeCall"],
                  "winner_id":winner["id"],"winner_sha256":winner["sha256"],
                  "scope":winner["scope"],"clauses":winner["clauses"]},
                  "stage_c_split": {"w_pos_ids": ["a"], "w_neg_ids": ["b"],
                                    "undetermined_ids": []}}}
    path = root / "calibration_bundle.json"
    path.write_text(json.dumps(bundle))
    monkeypatch.setattr(intake, "create_database", lambda *a, **k: tmp_path / "db")
    forbidden = intake.load_intake(path, tmp_path / "work")["forbidden_literals"]
    assert not {"move", "get", "reset", "p", "q"} & forbidden


def test_symbolizer_prefers_user_frame_over_ubsan_system_header(monkeypatch):
    from varyroot_v2.core import sandbox
    frames = {"0x1": ("std::unique_ptr<Obj>::operator*", "/usr/include/c++/13/bits/unique_ptr.h", 99, 5),
              "0x2": ("eval_move_assign", "/work/witness.cpp", 7, 35)}
    monkeypatch.setattr(sandbox, "_symbol", lambda binary, offset: frames[offset])
    raw = ("/usr/include/c++/13/bits/unique_ptr.h:99:5: runtime error: null pointer\n"
           "(/bin-ro/witness.bin+0x1)\n(/bin-ro/witness.bin+0x2)\n")
    crash = sandbox.symbolize_sanitizer_log(raw, "/work/witness.bin")
    assert (crash["crash_function"], crash["crash_file"], crash["crash_line"],
            crash["crash_col"]) == ("eval_move_assign", "/work/witness.cpp", 7, 35)


def test_symbolizer_normalizes_libstdcpp_ubsan_path(monkeypatch):
    from varyroot_v2.core import sandbox
    header = "/usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/c++/13/bits/unique_ptr.h"
    frames = {"0x1": ("std::unique_ptr<Obj>::operator*", header, 454, 9),
              "0x2": ("eval_move_assign", "/work/witness.cpp", 7, 35)}
    monkeypatch.setattr(sandbox, "_symbol", lambda binary, offset: frames[offset])
    raw = f"{header}:454:9: runtime error: null pointer\n(/bin-ro/witness.bin+0x1)\n(/bin-ro/witness.bin+0x2)\n"
    crash = sandbox.symbolize_sanitizer_log(raw, "/work/witness.bin")
    assert (crash["crash_function"], crash["crash_file"], crash["crash_line"]) == (
        "eval_move_assign", "/work/witness.cpp", 7)


def test_cpp_heavy_ir_import_is_rejected_without_changing_c_gate():
    from varyroot_v2.stage_c import gates
    qll = "import semmle.code.cpp.dataflow.new.DataFlow"
    with pytest.raises(gates.GateError, match="ql_antipattern:heavy_cpp_ir_import"):
        gates._check_antipatterns(qll, language="c++")
    gates._check_antipatterns(qll, language="c")
    qll = "import semmle.code.cpp.controlflow.Guards"
    with pytest.raises(gates.GateError, match="ql_antipattern:heavy_cpp_ir_import"):
        gates._check_antipatterns(qll, language="c++")
    gates._check_antipatterns(qll, language="c")
