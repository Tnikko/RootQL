"""Offline regression tests for family metadata and stage dispatch."""
import dataclasses
import hashlib
import io
import json
import tokenize

import pytest


def test_registry_covers_every_contract_hook_and_preserves_npd_metadata():
    from varyroot_v2.core.families import ALL_HOOK_SIGNATURES, FAMILIES, get_family, source_ext
    from varyroot_v2.core.schemas import ALLOWED_CONTRACT_HOOKS
    assert set(ALL_HOOK_SIGNATURES) == ALLOWED_CONTRACT_HOOKS
    npd = FAMILIES["npd"]
    assert (npd.family, npd.stem, npd.language, npd.std, npd.oracle) == (
        "npd", "npd", "c", "c11", "ubsan_asan")
    assert npd.require_benign_reaches_fault_line
    assert get_family("npd") is npd
    assert source_ext("c++") == ".cpp"
    assert source_ext("c") == ".c"
    with pytest.raises(ValueError, match="^unsupported_family:absent$"):
        get_family("absent")


def test_codeql_builder_avoids_python_312_nested_fstring_quotes():
    from pathlib import Path
    import varyroot_v2.core.codeql as codeql
    tokens = list(tokenize.generate_tokens(
        io.StringIO(Path(codeql.__file__).read_text()).readline))
    outer = []
    for token in tokens:
        if token.type == getattr(tokenize, "FSTRING_START", -1):
            outer.append('"' if '"' in token.string else "'")
        elif token.type == getattr(tokenize, "FSTRING_END", -1):
            outer.pop()
        elif token.type == tokenize.STRING and outer:
            assert token.string[0] != outer[-1], token.string



def test_old_calibration_bundle_defaults_to_npd_c11(tmp_path, monkeypatch):
    from varyroot_v2.stage_c import intake
    root = tmp_path / "stage_b"
    witness = root / "witnesses"
    witness.mkdir(parents=True)
    observations = []
    for ident, expectation in (("p", "alert"), ("n", "quiet")):
        witness_source="int eval(void) { return 0; }\n"
        (witness / (ident + ".c")).write_text(witness_source)
        observations.append({
            "witness_id": ident, "source_relpath": "witnesses/" + ident + ".c",
            "target_function": "eval", "target_sink_spans": [
                {"begin": [1, 1], "end": [1, 2]}],
            "static_expectation": expectation,
            "source_sha256": hashlib.sha256(witness_source.encode()).hexdigest()})
    winner = {"id": "H1@v1", "scope": "C NPD",
              "clauses": [{"clause_id": "c1", "text": "rule"}]}
    winner["sha256"] = hashlib.sha256(json.dumps(winner,sort_keys=True,
        separators=(",",":"),ensure_ascii=False).encode("utf-8")).hexdigest()
    bundle = {
        "seed_id": "old", "status": "calibrated",
        "hypotheses_and_predictions": {"versions": [{"id": "S0@v1"},winner],
                                       "alive_ids": [winner["id"]]},
        "dynamic_observations": observations,
        "static_proofs_and_split": {
            "s_star": {"contract_roles": ["customNullableReturn"],
                       "winner_id": winner["id"], "winner_sha256": winner["sha256"],
                       "scope": winner["scope"], "clauses": winner["clauses"]},
            "stage_c_split": {"w_pos_ids": ["p"], "w_neg_ids": ["n"],
                              "undetermined_ids": []}}}
    path = root / "calibration_bundle.json"
    path.write_text(json.dumps(bundle))
    calls = []
    def fake_database(source_root, relpaths, db_dir, **kwargs):
        calls.append((list(relpaths), kwargs))
        return db_dir
    monkeypatch.setattr(intake, "create_database", fake_database)
    context = intake.load_intake(path, tmp_path / "work")
    assert (context["family"], context["language"], context["std"]) == ("npd", "c", "c11")
    assert calls == [(["p.c", "n.c"], {"language": "c", "std": "c11"})]


def test_virtual_family_drives_scaffold_prompt_pack_and_gates(tmp_path, monkeypatch):
    from varyroot_v2.core.families import FAMILIES
    from varyroot_v2.core.pack_verify import verify_pack_dir
    from varyroot_v2.stage_c import gates, synthesizer
    from varyroot_v2.stage_c.scaffold import render_scaffold
    from varyroot_v2.stage_c.packager import freeze_pack
    source = ("struct obj { int value; };\n"
              "extern struct obj *make(void);\n"
              "int vr_probe_entry(void) {\n"
              "  struct obj *p = make();\n"
              "  return p->value;\n"
              "}\n")
    dummy = dataclasses.replace(
        FAMILIES["npd"], family="dummy_mem", stem="dmem",
        contract_hooks=("customFreeCall",), primary_contract_hook="customFreeCall",
        declared_slots=("dummy_slot",), contract_slots=("dummy_slot",),
        slot_priorities={"dummy_slot": 1},
        slot_descriptions="Slot meanings: dummy_slot is a declared source. ",
        probe_spec={"source": source, "entry_fn": "vr_probe_entry",
                    "sink_text": "p->value", "sink_line": 5,
                    "overlay_hook": "customFreeCall",
                    "overlay_body": 'call.getTarget().hasName("make")'})
    monkeypatch.setitem(FAMILIES, "dummy_mem", dummy)
    scaffold = render_scaffold(tmp_path / "scaffold", {
        "contract_roles": ["customFreeCall"]}, family="dummy_mem")
    assert scaffold["declared_slots"] == ("dummy_slot",)
    assert "customFreeCall(FunctionCall call, int argIndex)" in scaffold["contract_file"].read_text()
    assert "dummy_slot" in scaffold["spec_card"]
    assert "std_nullable_return" not in scaffold["spec_card"]
    prompts = []
    class Client:
        def ask(self, messages, *, max_tokens):
            prompts.append(messages[0]["content"])
            return {"qll": "import cpp"}
    monkeypatch.setattr(gates, "run_gates", lambda mode, *a, **k:
                        {"gate5_probe": None})
    context = {"s0": {}, "s_star": {}, "sources": {}, "by_id": {},
               "w_pos_ids": [], "w_neg_ids": []}
    assert synthesizer.run_synthesis(Client(), context, scaffold, max_rounds=1)[
        "status"] == "ready_to_freeze"
    assert len(prompts) == 2
    for prompt in prompts:
        assert "customFreeCall" in prompt and "dummy_slot" in prompt
        assert "customNullableReturn" not in prompt
        assert "std_nullable_return" not in prompt
    frozen = freeze_pack(
        tmp_path / "pack", {"bundle": {"seed_id": "s"},
                            "calibration_bundle_sha256": "digest"},
        scaffold, "import cpp", "import cpp", pack_key="generic-dmem-s")
    pack = verify_pack_dir(frozen["path"])
    assert pack["family"] == "dummy_mem"
    assert pack["slots"] == ["dummy_slot"]
    row = {"slot": "dummy_slot"}
    monkeypatch.setattr(gates, "_compile_and_run", lambda *a: ({}, [row]))
    assert gates._candidate_cell("q0_baseline", "import cpp", scaffold, tmp_path / "db")[1] == [row]
    row["slot"] = "std_nullable_return"
    with pytest.raises(gates.GateError, match="undeclared_slot"):
        gates._candidate_cell("q0_baseline", "import cpp", scaffold, tmp_path / "db")
    row["slot"] = "dummy_slot"
    monkeypatch.setattr(gates.codeql, "create_database",
                        lambda *a, **k: tmp_path / "probe_db")
    seen = []
    def probe_query(pack, query, db, logs):
        overlay = pack.parent.name == "probe_overlay"
        contract = (pack / "generic_dmem_contract.qll").read_text()
        seen.append((overlay, contract))
        hit = {"path": "vr_probe.c", "function": "vr_probe_entry",
               "kind": "alert", "sl": "5", "sc": "10", "el": "5", "ec": "17",
               "source_call": "make", "slot": "dummy_slot"}
        return {}, [hit] if overlay else []
    monkeypatch.setattr(gates, "_compile_and_run", probe_query)
    result = gates._probe_delta("import cpp", scaffold)
    assert result == {"zero_alerts": 0, "overlay_alerts": 1, "delta": 1}
    assert len(seen) == 2
    assert 'call.getTarget().hasName("make")' in seen[1][1]


def test_no_contract_family_has_empty_socket_and_no_probe(tmp_path, monkeypatch):
    from varyroot_v2.core.families import FAMILIES
    from varyroot_v2.core.pack_verify import verify_pack_dir
    from varyroot_v2.stage_c import gates
    from varyroot_v2.stage_c.scaffold import render_scaffold
    from varyroot_v2.stage_c.packager import freeze_pack
    profile = dataclasses.replace(
        FAMILIES["npd"], family="plain", stem="plain", contract_hooks=(),
        primary_contract_hook=None, declared_slots=("plain_slot",),
        contract_slots=(), slot_priorities={"plain_slot": 1},
        slot_descriptions="Slot meanings: plain_slot. ", probe_spec=None)
    monkeypatch.setitem(FAMILIES, "plain", profile)
    scaffold = render_scaffold(tmp_path / "scaffold", {
        "contract_roles": []}, family="plain")
    assert scaffold["contract_file"].read_text() == "import cpp\n"
    assert "Declared contract hooks: none." in scaffold["spec_card"]
    receipt = {"wall_seconds": 0, "memory_peak_bytes": 0}
    monkeypatch.setattr(gates, "_candidate_cell",
                        lambda *a, **k: (receipt, []))
    context = {"db_train": tmp_path / "db", "forbidden_literals": set(),
               "w_pos_ids": [], "w_neg_ids": []}
    result = gates.run_gates("qstar_calibrated", "import cpp", scaffold, context)
    assert result["gate5_probe"] is None
    frozen = freeze_pack(
        tmp_path / "pack", {"bundle": {"seed_id": "s"},
                            "calibration_bundle_sha256": "digest"},
        scaffold, "import cpp", "import cpp", pack_key="generic-plain-s")
    assert verify_pack_dir(frozen["path"])["contract_signatures"] == {}


def test_stage_b_rejects_unregistered_or_mismatched_family(tmp_path, monkeypatch):
    from varyroot_v2.core.families import FAMILIES
    from varyroot_v2.stage_b import intake
    bundle = {
        "status": "ready_for_stage_b", "seed_id": "s", "family": "absent",
        "language": "c", "std": "c11", "oracle": "ubsan_asan",
        "target_function": "case_x", "harness_files": {
            "before": "harness_before.c", "after": "harness_after.c"},
        "toolchain": {}, "source_sha256": "abc", "assumptions": [],
        "introduced_macros_and_stubs": [], "trigger_args": ["null"],
        "benign_args": [["ok"]], "oracle_observations": {
            "before": "confirmed_trigger", "after": "guarded_on_input"},
        "s0": {"id": "S0", "scope": "C NPD", "clauses": [
            {"clause_id": "s", "text": "s"}]},
        "hypotheses": []}
    path = tmp_path / "seed_bundle.json"
    monkeypatch.setattr(intake, "adjudicate",
                        lambda *a, **k: pytest.fail("unexpected execution"))
    path.write_text(json.dumps(bundle))
    with pytest.raises(ValueError, match="unsupported_stage_b_scope"):
        intake.load_intake(path)
    bundle["family"] = "npd"
    bundle["std"] = "c++20"
    path.write_text(json.dumps(bundle))
    with pytest.raises(ValueError, match="unsupported_stage_b_scope"):
        intake.load_intake(path)


def test_proof_dispatch_rejects_unknown_family():
    from varyroot_v2.stage_b.proofs import get_proof
    assert get_proof("npd").__name__.endswith(".npd")
    with pytest.raises(ValueError, match="^unsupported_family:absent$"):
        get_proof("absent")



def test_revision_prompt_uses_registered_family_scope(monkeypatch):
    from varyroot_v2.core.families import FAMILIES
    from varyroot_v2.stage_b.calibrator import revise
    profile = dataclasses.replace(FAMILIES["npd"], family="dummy_mem",
                                  scope_label="Synthetic Memory")
    monkeypatch.setitem(FAMILIES, "dummy_mem", profile)
    prompts = []
    class Client:
        def ask(self, messages, *, max_tokens):
            prompts.append(messages[0]["content"])
            return {"hypothesis": {"scope": "Synthetic Memory",
                                   "clauses": [{"clause_id": "s", "text": "s"}],
                                   "predictions": []}}
    revise(Client(), [], [], 256, sources_by_id={}, family="dummy_mem")
    assert "Synthetic Memory" in prompts[0]
    assert "C NPD" not in prompts[0]


def test_crash_kind_matches_family_all_11_families():
    from varyroot_v2.core.families import FAMILIES, crash_kind_matches_family
    valid = {
        "npd": "ubsan: member access within null pointer",
        "uaf_df": "asan:heap-use-after-free",
        "oob": "asan:heap-buffer-overflow",
        "uninit_ptr": "asan:unknown-crash",
        "fmtstr": "asan:stack-buffer-overflow",
        "dbz": "ubsan:division by zero",
        "alloc_ovf": "ubsan:unsigned integer overflow",
        "cpp_uam": "ubsan: member call on null pointer",
        "cpp_ptr_uaf": "asan:heap-use-after-free",
        "cpp_dangling_view": "asan:stack-use-after-scope",
        "cpp_vec_invalid": "asan:heap-use-after-free",
    }
    assert set(valid) == set(FAMILIES)
    assert all(FAMILIES[family].crash_kind_patterns for family in valid)
    for family, kind in valid.items():
        assert crash_kind_matches_family(family, kind), (family, kind)
        assert crash_kind_matches_family(family, kind.upper()), (family, kind)
        assert not crash_kind_matches_family(family, None)
        assert not crash_kind_matches_family(family, "")
    for family, kind in (
        ("dbz", "asan:SEGV"),
        ("alloc_ovf", "ubsan:division by zero"),
        ("cpp_ptr_uaf", "asan:SEGV"),
        ("uaf_df", "ubsan:division by zero"),
        ("oob", "asan:heap-use-after-free"),
        ("npd", "asan:heap-use-after-free"),
        ("fmtstr", "ubsan:division by zero"),
    ):
        assert not crash_kind_matches_family(family, kind), (family, kind)
    with pytest.raises(ValueError, match="unsupported_family:unknown"):
        crash_kind_matches_family("unknown", "asan:SEGV")


def test_witness_prompt_guidance_has_no_verbatim_code_template_overlap_with_holdout():
    import re
    from pathlib import Path
    from varyroot_v2.core.families import FAMILIES

    templates = (
        r"\{[^}]*;[^}]*\}",
        r"\bif\s*\([^)]*\)\s*(?:\{|return\b|goto\b)",
        r"\b(?:for|while)\s*\(",
        r"=\s*\{[^}]*\}",
        r"\b(?:struct|static|extern)\s+[A-Za-z_]\w*\s*(?:\*\s*)?[A-Za-z_]\w*\s*[=;,]",
        r"\b(?:static|extern)\s+(?:const\s+)?(?:struct\s+\w+|void|int|char|size_t|uint\d+_t)\s*\*?\s*[A-Za-z_]\w*\s*\(",
    )
    fixtures = Path(__file__).parent / "fixtures"
    assert len(FAMILIES) == 11
    for family, profile in FAMILIES.items():
        guidance = profile.witness_prompt_guidance
        assert len(guidance) >= 200, family
        for axis in profile.pos_axis_catalog | profile.neg_axis_catalog:
            assert axis in guidance, (family, axis)
        for pattern in templates:
            assert re.search(pattern, guidance) is None, (family, pattern)
        normalized_guidance = re.sub(r"\s+", "", guidance)
        holdout_dir = fixtures / f"{family}_holdout"
        for path in sorted(holdout_dir.rglob("*")):
            if path.suffix not in {".c", ".cpp"}:
                continue
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                stripped = line.strip()
                if (not stripped or stripped.startswith(("//", "/*", "#include"))
                        or re.fullmatch(r"(?:return\s+0\s*;|[{}])", stripped)):
                    continue
                normalized_line = re.sub(r"\s+", "", line)
                if len(normalized_line) >= 16:
                    assert stripped not in guidance, (family, path.name)
                    assert normalized_line not in normalized_guidance, (family, path.name)


def test_family_extra_probe_specs_coordinates_and_hooks_valid():
    from varyroot_v2.core.families import FAMILIES
    assert len(FAMILIES)==11
    for family,profile in FAMILIES.items():
        probes=([profile.probe_spec] if profile.probe_spec is not None else [])+list(profile.extra_probe_specs)
        for probe in probes:
            lines=probe["source"].splitlines()
            assert 1<=probe["sink_line"]<=len(lines),family
            assert probe["sink_text"] in lines[probe["sink_line"]-1],family
            base=set(probe.get("base_overlay_hooks",{}))
            assert probe["overlay_hook"] in profile.contract_hooks,family
            assert base<=set(profile.contract_hooks),family
            assert probe["overlay_hook"] not in base,family
            assert probe.get("probe_mode","add") in {"add","suppress"},family
    assert {name:len(FAMILIES[name].extra_probe_specs) for name in
            ("uaf_df","uninit_ptr","alloc_ovf")}=={
            "uaf_df":1,"uninit_ptr":1,"alloc_ovf":1}
