"""Regression tests for sanitizer attribution and family sink dispatch."""
from types import SimpleNamespace

from varyroot_v2.core import sandbox
from varyroot_v2.stage_b import adjudicator


def test_asan_primary_stack_skips_interceptor_and_free_history(monkeypatch):
    symbols = {
        "0x1": ("__interceptor_free", "/llvm/compiler-rt/asan.cpp", 11, 2),
        "0x2": ("handle_pkt", "/work/witness.c", 19, 7),
        "0x3": ("other_release", "/work/witness.c", 31, 4),
    }
    monkeypatch.setattr(sandbox, "_symbol", lambda binary, offset: symbols[offset])
    raw = (
        "ERROR: AddressSanitizer: attempting double-free\n"
        "#0 0x1 (/bin-ro/witness.bin+0x1)\n"
        "#1 0x2 (/bin-ro/witness.bin+0x2)\n"
        "freed by thread T0 here:\n"
        "#0 0x3 (/bin-ro/witness.bin+0x3)\n"
        "SUMMARY: AddressSanitizer: attempting-double-free\n"
    )
    got = sandbox.symbolize_sanitizer_log(raw, "/work/witness.bin")
    assert got["crash_kind"] == "asan:attempting-double-free"
    assert (got["crash_function"], got["crash_line"], got["crash_col"]) == ("handle_pkt", 19, 7)


def test_asan_target_span_precedes_interceptor_filter(monkeypatch):
    monkeypatch.setattr(sandbox, "_symbol", lambda binary, offset: {
        "0x1": ("memcpy", "/work/witness.c", 8, 2),
        "0x2": ("handle_pkt", "/work/witness.c", 17, 11),
    }[offset])
    raw = ("#0 (/bin-ro/witness.bin+0x1)\n#1 (/bin-ro/witness.bin+0x2)\n"
           "SUMMARY: AddressSanitizer: heap-use-after-free\n")
    got = sandbox.symbolize_sanitizer_log(raw, "/work/witness.bin",
                                         target_fn_span=(15, 25, "handle_pkt"))
    assert (got["crash_function"], got["crash_line"], got["crash_col"]) == ("handle_pkt", 17, 11)


def test_adjudicator_uses_family_sinks_and_narrows_crash(monkeypatch, tmp_path):
    source = "int f(void) { return 0; }\n"
    path = tmp_path / "witness.c"
    path.write_text(source)
    fn = {"kind": "FunctionDecl"}
    first = {"kind": "CallExpr", "tag": "first"}
    second = {"kind": "CallExpr", "tag": "second"}
    class Proof:
        @staticmethod
        def _function(tree, name): return fn
        @staticmethod
        def _fingerprint(node): return "fp"
        @staticmethod
        def _walk(node): return [node]
        @staticmethod
        def _span(node, text): return {
            "first": ((1, 1), (1, 4)),
            "second": ((1, 10), (1, 18)),
        }.get(node.get("tag"))
        @staticmethod
        def find_sinks(node, text): return [first, second]
        @staticmethod
        def _static_proof(*args, **kwargs): return "outside_narrow_whitelist"
        @staticmethod
        def _axis(node, proof, sinks=()): return "second_axis" if sinks == [second] else "both_axis"
    monkeypatch.setattr(adjudicator, "get_proof", lambda family: Proof)
    monkeypatch.setattr(adjudicator, "dump_ast_json", lambda *args, **kwargs: {})
    monkeypatch.setattr(adjudicator, "compile_sanitizer", lambda *args, **kwargs: None)
    monkeypatch.setattr(adjudicator, "run_isolated", lambda *args, **kwargs:
                        SimpleNamespace(returncode=1, stderr="ASan", stdout=""))
    monkeypatch.setattr(adjudicator, "symbolize_sanitizer_log", lambda raw, binary:
                        {"crash_kind": "asan:heap-use-after-free",
                         "crash_file": str(binary.parent / "witness.c"),
                         "crash_line": 1, "crash_col": 12})
    got = adjudicator.adjudicate("x", path, {"trigger_args": [], "benign_args": [[]]}, "f",
                                family="uaf_df")
    assert got["sink_count"] == 1
    assert got["target_sink_spans"] == [{"begin": [1, 10], "end": [1, 18]}]
    assert got["mechanical_axis"] == "second_axis"
    assert got["counts_for_axis_gate"]
import pytest

@pytest.mark.parametrize("sink", [
    "free(p);",
    "memcpy(dst, p, 1);",
    "return (int)strlen(p);",
])
def test_real_asan_reports_user_callsite(tmp_path, sink):
    source = (
        "#include <stdlib.h>\n#include <string.h>\n"
        "__attribute__((noinline,optnone)) int handle_pkt(void) {\n"
        "  char *p = malloc(16);\n"
        "  if (!p) return -1;\n"
        "  p[0] = 'x';\n"
        "  free(p);\n"
        "  char dst[16] = {0};\n"
        f"  {sink}\n"
        "  return dst[0];\n"
        "}\n"
        "int main(void) { return handle_pkt(); }\n"
    )
    src = tmp_path / "witness.c"
    binary = tmp_path / "witness.bin"
    src.write_text(source)
    sandbox.compile_sanitizer(src, binary)
    run = sandbox.run_isolated(binary, [])
    assert run.returncode != 0
    got = sandbox.symbolize_sanitizer_log(run.stderr, binary)
    assert got["crash_kind"] and got["crash_kind"].startswith("asan:")
    assert got["crash_function"] == "handle_pkt"
    assert got["crash_file"] == str(src)
    assert got["crash_line"] == 9
def test_libc_name_is_kept_without_later_user_frame(monkeypatch):
    symbols = {
        "0x1": ("free", "/work/witness.c", 9, 3),
        "0x2": ("runtime_helper", "/usr/lib/llvm-18/lib/clang/asan.cpp", 20, 2),
        "0x3": ("asan_report", "/llvm/compiler-rt/asan.cpp", 21, 2),
    }
    monkeypatch.setattr(sandbox, "_symbol", lambda binary, offset: symbols[offset])
    raw = ("#0 (/bin-ro/witness.bin+0x1)\n"
           "#1 (/bin-ro/witness.bin+0x2)\n"
           "#2 (/bin-ro/witness.bin+0x3)\n"
           "SUMMARY: AddressSanitizer: attempting-double-free\n")
    got = sandbox.symbolize_sanitizer_log(raw, "/work/witness.bin")
    assert (got["crash_function"], got["crash_line"]) == ("free", 9)
