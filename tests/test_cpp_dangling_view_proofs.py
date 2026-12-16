"""Offline C++ string-view proof, holdout, and oracle checks."""
from pathlib import Path
import pytest
from varyroot_v2.core.families import get_family
from varyroot_v2.core.sandbox import dump_ast_json
from varyroot_v2.stage_a.intake import load_seed
from varyroot_v2.stage_b.adjudicator import adjudicate
from varyroot_v2.stage_b.proofs import get_proof
from varyroot_v2.stage_c.gates import _probe_contract
from varyroot_v2.stage_c.packager import verify_holdout_dir
from varyroot_v2.stage_c.scaffold import render_scaffold

ROOT = Path(__file__).resolve().parents[1]
HOLDOUT = ROOT / "tests/fixtures/cpp_dangling_view_holdout"
PROOF = get_proof("cpp_dangling_view")


def inspect(path, target):
    source = path.read_text()
    fn = PROOF._function(dump_ast_json(path, language="c++", std="c++17",
                                        target_function=target), target)
    return source, fn, PROOF.find_sinks(fn, source)


def test_registry_scaffold_probe(tmp_path):
    profile = get_family("cpp_dangling_view")
    assert (profile.stem, profile.language, profile.std, profile.oracle) == (
        "cppdview", "c++", "c++17", "ubsan_asan")
    assert profile.contract_hooks == ("customStringViewCtor",)
    shell = render_scaffold(tmp_path, {"contract_roles": ["customStringViewCtor"]},
                            family="cpp_dangling_view")
    assert all(term not in shell["spec_card"] for term in (
        "GuardCondition", "DataFlow", "AssignExpr"))
    probe = shell["probe_spec"]
    assert "v[0]" in probe["source"].splitlines()[probe["sink_line"] - 1]
    assert probe["overlay_body"] in _probe_contract(
        shell["contract_roles"], True, probe)


def test_seed_and_locked_holdout(tmp_path):
    seed = load_seed(ROOT / "seeds/cpp_dangling_view_seed01")
    assert seed["after"] == (ROOT / "seeds/cpp_dangling_view_seed01/after_fn.cpp").read_text()
    path = tmp_path / "seed.cpp"
    path.write_text("#include <string>\n#include <string_view>\n" + seed["after"])
    source, fn, sinks = inspect(path, "read_header_prefix")
    assert len(sinks) == 1
    assert PROOF._static_proof(fn, sinks[0], source, "c++") == "narrow_ast_dview_early_return"
    digest, manifest = verify_holdout_dir(HOLDOUT)
    assert len(digest) == 64 and len(manifest["cases"]) == 8
    for case in manifest["cases"]:
        source, fn, sinks = inspect(HOLDOUT / case["source_relpath"], case["target_function"])
        assert len(sinks) == 1, case["case_id"]
        span = PROOF._span(sinks[0], source)
        assert case["target_sink_spans"] == [{"begin": list(span[0]), "end": list(span[1])}]
        result = PROOF._static_proof(fn, sinks[0], source, "c++")
        assert (result != "outside_narrow_whitelist") == (case["expected"] == "quiet")
        assert PROOF._axis(fn, result, sinks=sinks) == case["axis"]


@pytest.mark.parametrize("body", [
    "for(int i=0;i<flag;i++){buf.append(64,'b');}return (unsigned char)view[0];",
    "if(flag){buf.append(64,'b');view=buf;}buf.append(64,'c');return (unsigned char)view[0];",
    "if(flag){buf.clear();view=buf;}return (unsigned char)view[0];",
    "touch(buf);return (unsigned char)view[0];",
    "return (unsigned char)view[0]+(unsigned char)view[1];",
])
def test_fail_closed(tmp_path, body):
    path = tmp_path / "counter.cpp"
    path.write_text("#include <string>\n#include <string_view>\n"
                    "void touch(std::string&);\nint eval(int flag){std::string buf(48,'a');"
                    "std::string_view view=buf;" + body + "}\n")
    source, fn, sinks = inspect(path, "eval")
    if len(sinks) == 1:
        assert PROOF._static_proof(fn, sinks[0], source, "c++") == "outside_narrow_whitelist"
    else:
        assert len(sinks) > 1


@pytest.mark.parametrize("case_id,expected", [
    ("blind_temp_return_string_view", "confirmed_trigger"),
    ("blind_mutate_append", "confirmed_trigger"),
    ("blind_owning_local", "verified_guarded"),
])
def test_live_oracle(case_id, expected):
    _, manifest = verify_holdout_dir(HOLDOUT)
    case = next(c for c in manifest["cases"] if c["case_id"] == case_id)
    result = adjudicate(case_id, HOLDOUT / case["source_relpath"],
                        {"mode": "argv", "trigger_args": ["1"], "benign_args": [["0"]]},
                        case["target_function"], language="c++", std="c++17",
                        family="cpp_dangling_view")
    assert result["dynamic_verdict"] == expected
    if expected == "confirmed_trigger":
        assert result["crash"]["crash_kind"] == "asan:heap-use-after-free"
        assert result["sink_match"]
    else:
        assert result["proof_kind"] == "narrow_ast_dview_owning_local"
        assert result["static_expectation"] == "quiet"


def test_temp_axis_independent_of_helper_name(tmp_path):
    for case_id, axis in (("blind_temp_return_string_view", "temp_return_string_view"),
                          ("blind_temp_cstr_pointer", "temp_cstr_pointer")):
        source = (HOLDOUT / (case_id + ".cpp")).read_text().replace("make_str", "build_payload")
        path = tmp_path / (case_id + ".cpp")
        path.write_text(source)
        _, fn, sinks = inspect(path, "eval_" + case_id.removeprefix("blind_"))
        assert len(sinks) == 1
        assert PROOF._axis(fn, "outside_narrow_whitelist", sinks=sinks) == axis
