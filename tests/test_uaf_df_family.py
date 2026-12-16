import pytest
from varyroot_v2.core.sandbox import dump_ast_json
from varyroot_v2.stage_b.proofs import get_proof


def judge(tmp_path, body):
    source = "#include <stdlib.h>\n#include <string.h>\n#include <stdio.h>\nstruct node { int val; };\nint target(int drop) { struct node *p = malloc(sizeof(*p)); if (!p) { return -1; } " + body + " }\n"
    path = tmp_path / "witness.c"
    path.write_text(source)
    proof = get_proof("uaf_df")
    fn = proof._function(dump_ast_json(path), "target")
    sinks = proof.find_sinks(fn, source)
    kind = proof._static_proof(fn, sinks[0], source, "c") if sinks else "missing"
    return kind, proof._axis(fn, kind, sinks), sinks


@pytest.mark.parametrize(("body", "expected"), [
    ("free(p); return p->val;", "direct_uaf_deref"),
    ("free(p); free(p); return 0;", "double_free_direct"),
    ("free(p); return strlen((char *)p);", "uaf_lib_call_sink"),
    ("struct node *a = p; free(p); return a->val;", "alias_uaf_or_df"),
    ("if (drop) { free(p); } return p->val;", "non_exiting_free_branch"),
    ("struct node *q = realloc(p, 4096); (void)q; return p->val;", "realloc_stale_ptr"),
])
def test_positive_axes(tmp_path, body, expected):
    kind, axis, sinks = judge(tmp_path, body)
    assert kind == "outside_narrow_whitelist"
    assert axis == expected
    assert sinks


@pytest.mark.parametrize(("body", "expected"), [
    ("if (drop) { free(p); return -1; } int v = p->val; free(p); return v;", "early_return_after_free"),
    ("if (drop) { free(p); goto done; } int v = p->val; free(p); return v; done: return -1;", "early_goto_after_free"),
    ("if (drop) { free(p); p = NULL; } free(p); return 0;", "null_reset_after_free"),
    ("struct node fallback = {0}; if (drop) { free(p); p = &fallback; } return p->val;", "rebind_after_free"),
    ("int v = 0; if (drop) { free(p); } else { v = p->val; free(p); } return v;", "exclusive_branch_free"),
])
def test_guard_axes(tmp_path, body, expected):
    kind, axis, sinks = judge(tmp_path, body)
    assert kind == "narrow_ast_" + expected
    assert axis == expected
    assert sinks


@pytest.mark.parametrize("body", [
    "struct node *a = p; if (drop) { free(p); p = NULL; } return a->val;",
    "struct node fallback = {0}; if (drop) { free(p); p = &fallback; } free(p); return 0;",
    "if (drop) { free(p); return -1; } free(p); return p->val;",
    "for (int i = 0; i < 1; ++i) { free(p); } return p->val;",
])
def test_unsound_shapes_rejected(tmp_path, body):
    kind, _, _ = judge(tmp_path, body)
    assert kind == "outside_narrow_whitelist"


def test_null_reset_guarded_use(tmp_path):
    kind, axis, _ = judge(tmp_path, "if (drop) { free(p); p = NULL; } if (!p) { return -1; } int v = p->val; free(p); return v;")
    assert (kind, axis) == ("narrow_ast_null_reset_after_free", "null_reset_after_free")


def test_heap_rebind_with_initialization(tmp_path):
    kind, axis, _ = judge(tmp_path, "if (drop) { free(p); p = malloc(sizeof(*p)); if (!p) { return -1; } p->val = 9; } int v = p->val; free(p); return v;")
    assert (kind, axis) == ("narrow_ast_rebind_after_free", "rebind_after_free")


def test_realloc_rebind(tmp_path):
    kind, axis, _ = judge(tmp_path, "if (drop) { struct node *q = realloc(p, 4096); if (!q) { return -1; } p = q; } int v = p->val; free(p); return v;")
    assert (kind, axis) == ("narrow_ast_rebind_after_free", "rebind_after_free")


def test_holdout_manifest_locked():
    from pathlib import Path
    from varyroot_v2.stage_c.packager import verify_holdout_dir
    directory = Path(__file__).resolve().parent / "fixtures/uaf_df_holdout"
    assert verify_holdout_dir(directory)
    import json
    manifest = json.loads((directory / "manifest.json").read_text())
    proof = get_proof("uaf_df")
    for case in manifest["cases"]:
        path = directory / case["source_relpath"]
        source = path.read_text()
        fn = proof._function(dump_ast_json(path), case["target_function"])
        sinks = proof.find_sinks(fn, source)
        span = proof._span(sinks[0], source)
        assert [{"begin": list(span[0]), "end": list(span[1])}] == case["target_sink_spans"]


def test_stage_a_seed_offline(tmp_path):
    from pathlib import Path
    from varyroot_v2.stage_a.intake import load_seed
    from varyroot_v2.stage_a.harness import assemble, check_harness
    from varyroot_v2.stage_a.oracle import observe
    from varyroot_v2.stage_b.adjudicator import adjudicate
    seed = load_seed(Path(__file__).resolve().parents[1] / "seeds/uaf_df_seed01")
    response = {
        "prefix": '#include <stdlib.h>\n#include <stdio.h>\nstruct pkt { int len; };\nstruct pkt *alloc_pkt(void);\nvoid log_drop(const char *msg);',
        "stubs": 'struct pkt *alloc_pkt(void) { struct pkt *p = malloc(sizeof(*p)); if (p) p->len = 7; return p; }\nvoid log_drop(const char *msg) { (void)msg; }',
        "driver_main": 'int main(int argc, char **argv) { int r = handle_pkt(atoi(argv[1])); printf("VR_RET=%d\\n", r); return 0; }',
        "trigger_args": ["1"], "benign_args": [["0"]],
        "target_expr": "p->len", "assumptions": [],
    }
    pair = assemble(seed, response)
    assert check_harness(pair, seed)
    obs = observe(seed, pair)
    assert (obs["before"], obs["after"]) == ("confirmed_trigger", "guarded_on_input")
    before = tmp_path / "before.c"
    after = tmp_path / "after.c"
    before.write_text(pair["before"])
    after.write_text(pair["after"])
    execution = {"trigger_args": ["1"], "benign_args": [["0"]]}
    rb = adjudicate("before", before, execution, "handle_pkt", family="uaf_df")
    ra = adjudicate("after", after, execution, "handle_pkt", family="uaf_df")
    assert (rb["dynamic_verdict"], rb["static_expectation"], rb["mechanical_axis"]) == (
        "confirmed_trigger", "alert", "non_exiting_free_branch")
    fault_line = pair["before"].splitlines()
    expected_line = next(i for i, line in enumerate(fault_line, 1) if "int len = p->len;" in line)
    expected_col = fault_line[expected_line-1].index("p->len") + 1
    assert rb["target_sink_spans"] == [{
        "begin": [expected_line, expected_col],
        "end": [expected_line, expected_col + len("p->len") - 1]}]
    assert (ra["dynamic_verdict"], ra["static_expectation"], ra["mechanical_axis"]) == (
        "verified_guarded", "quiet", "early_return_after_free")


@pytest.mark.parametrize(("body", "args", "axis"), [
    ("free(p); return p->val;", ["1"], "direct_uaf_deref"),
    ("free(p); free(p); return 0;", ["1"], "double_free_direct"),
    ("if (drop) { free(p); } return p->val;", ["1"], "non_exiting_free_branch"),
    ("struct node *a = p; free(p); return a->val;", ["1"], "alias_uaf_or_df"),
    ("free(p); int v = 0; memcpy(&v, p, sizeof(v)); return v;", ["1"], "uaf_lib_call_sink"),
    ("struct node *q = realloc(p, 4096); (void)q; return p->val;", ["1"], "realloc_stale_ptr"),
])
def test_dynamic_positive_axes(tmp_path, body, args, axis):
    from varyroot_v2.stage_b.adjudicator import adjudicate
    source = ('#include <stdlib.h>\n#include <stdio.h>\n#include <string.h>\n'
              'struct node { int val; };\n'
              'int target(int drop) { struct node *p = malloc(sizeof(*p)); '
              'if (!p) { return -1; } p->val = 7; ' + body + ' }\n'
              'int main(int argc, char **argv) { int r = target(atoi(argv[1])); '
              'printf("VR_RET=%d\\n", r); return 0; }\n')
    path = tmp_path / "witness.c"
    path.write_text(source)
    result = adjudicate(axis, path, {"trigger_args": args, "benign_args": [["0"]]},
                        "target", family="uaf_df")
    assert (result["dynamic_verdict"], result["sink_match"], result["static_expectation"],
            result["mechanical_axis"]) == ("confirmed_trigger", True, "alert", axis), result
    target_text = ("free(p)" if axis == "double_free_direct" else
                   "memcpy(&v, p, sizeof(v))" if axis == "uaf_lib_call_sink" else
                   "a->val" if axis == "alias_uaf_or_df" else "p->val")
    line = source.splitlines()[4]
    col = line.rfind(target_text) + 1
    assert result["target_sink_spans"] == [{
        "begin": [5, col], "end": [5, col + len(target_text) - 1]}], result


@pytest.mark.parametrize(("body", "axis"), [
    ("if (drop) { free(p); return -1; } int v = p->val; free(p); return v;", "early_return_after_free"),
    ("if (drop) { free(p); goto done; } int v = p->val; free(p); return v; done: return -1;", "early_goto_after_free"),
    ("if (drop) { free(p); p = NULL; } free(p); return 0;", "null_reset_after_free"),
    ("struct node fallback = {0}; if (drop) { free(p); p = &fallback; } return p->val;", "rebind_after_free"),
    ("int v = 0; if (drop) { free(p); } else { v = p->val; free(p); } return v;", "exclusive_branch_free"),
])
def test_dynamic_guard_axes(tmp_path, body, axis):
    from varyroot_v2.stage_b.adjudicator import adjudicate
    source = ('#include <stdlib.h>\n#include <stdio.h>\n'
              'struct node { int val; };\n'
              'int target(int drop) { struct node *p = malloc(sizeof(*p)); '
              'if (!p) { return -1; } p->val = 7; ' + body + ' }\n'
              'int main(int argc, char **argv) { int r = target(atoi(argv[1])); '
              'printf("VR_RET=%d\\n", r); return 0; }\n')
    path = tmp_path / "witness.c"
    path.write_text(source)
    result = adjudicate(axis, path, {"trigger_args": ["1"], "benign_args": [["0"]]},
                        "target", family="uaf_df")
    assert (result["dynamic_verdict"], result["static_expectation"], result["proof_kind"],
            result["mechanical_axis"]) == (
        "verified_guarded", "quiet", "narrow_ast_" + axis, axis), result
    assert result["benign_sink_count"] >= 1


def test_null_reset_positive_branch(tmp_path):
    kind, axis, _ = judge(tmp_path, "int v = 0; if (drop) { free(p); p = NULL; } if (p) { v = p->val; free(p); } return v;")
    assert (kind, axis) == ("narrow_ast_null_reset_after_free", "null_reset_after_free")


@pytest.mark.parametrize("body", [
    "if (drop) { free(p); p->val = 1; p = NULL; } free(p); return 0;",
    "struct node fallback = {0}; if (drop) { free(p); p->val = 1; p = &fallback; } return p->val;",
    "if (drop) { free(p); return -1; } int v = p->val; free(p); return p->val + v;",
    "if (drop) { free(p); return -1; } int v = p->val; puts(\"x\"); free(p); return v;",
    "if (drop) { free(p); p = NULL; } int v = p->val; return v;",
])
def test_more_unsound_shapes_rejected(tmp_path, body):
    kind, _, _ = judge(tmp_path, body)
    assert kind == "outside_narrow_whitelist"


@pytest.mark.parametrize("body", [
    "if (drop) { free(p); p = NULL; } int v = p->val; if (!p) { return -1; } return v;",
    "struct node fallback = {0}; if (drop) { free(p); p = &fallback; } p = NULL; return p->val;",
    "int v = 0; if (drop) { free(p); } else { p = NULL; v = p->val; } return v;",
    "int v = 0; if (drop) { free(p); } else { puts(\"x\"); v = p->val; } return v;",
    "if (drop) { free(p); p = malloc(sizeof(*p)); if (!p) { return -1; } p = NULL; } return p->val;",
    "int v = 0; if (drop) { free(p); p = NULL; } if (p) { p = NULL; v = p->val; } return v;",
])
def test_surviving_path_soundness(tmp_path, body):
    kind, _, _ = judge(tmp_path, body)
    assert kind == "outside_narrow_whitelist"


@pytest.mark.parametrize("body", [
    "if (drop) { free(p); struct node fallback = {0}; p = &fallback; } return p->val;",
    "struct node fallback = {0}; if (drop) { free(p); goto done; p = &fallback; } return p->val; done: return -1;",
    "if (drop) { free(p); p = NULL; } realloc(p, 4096); return 0;",
])
def test_more_release_soundness(tmp_path, body):
    kind, _, _ = judge(tmp_path, body)
    assert kind == "outside_narrow_whitelist"


def test_goto_allows_harmless_statement(tmp_path):
    kind, axis, _ = judge(tmp_path, "if (drop) { free(p); int status = 1; (void)status; goto done; } int v = p->val; free(p); return v; done: return -1;")
    assert (kind, axis) == ("narrow_ast_early_goto_after_free", "early_goto_after_free")


def test_dynamic_branch_double_free_narrows_second_release(tmp_path):
    from varyroot_v2.stage_b.adjudicator import adjudicate
    source = ('#include <stdlib.h>\n#include <stdio.h>\n'
              'struct node { int val; };\n'
              'int target(int drop) { struct node *p = malloc(sizeof(*p)); '
              'if (!p) { return -1; } p->val = 7; if (drop) { free(p); free(p); return -1; } '
              'free(p); return 0; }\n'
              'int main(int argc, char **argv) { int r = target(atoi(argv[1])); '
              'printf("VR_RET=%d\\n", r); return 0; }\n')
    path = tmp_path / "branch_df.c"
    path.write_text(source)
    result = adjudicate("branch_df", path,
                        {"trigger_args": ["1"], "benign_args": [["0"]]},
                        "target", family="uaf_df")
    line = source.splitlines()[3]
    second = line.index("free(p)", line.index("free(p)") + 1) + 1
    assert (result["dynamic_verdict"], result["sink_match"], result["mechanical_axis"],
            result["static_expectation"]) == (
        "confirmed_trigger", True, "double_free_direct", "alert"), result
    assert result["target_sink_spans"] == [{
        "begin": [4, second], "end": [4, second + len("free(p)") - 1]}], result
    assert result["sink_count"] == 1
