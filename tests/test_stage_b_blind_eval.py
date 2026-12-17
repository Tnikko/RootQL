import hashlib
import json

import pytest

from varyroot_v2.core.llm import BudgetCapReached


def _versions():
    return [
        {"id": "H1@v1", "sha256": "sha-one", "scope": "scope-one",
         "clauses": [{"clause_id": "c1", "text": "first rule"}]},
        {"id": "H2@v1", "sha256": "sha-two", "scope": "scope-two",
         "clauses": [{"clause_id": "c2", "text": "second rule"}]},
    ]


def _source(ident):
    return ("#include <stdio.h>\n"
            f"int case_{ident}(void) {{\n"
            "  int value = 1;\n"
            "  value += 1;\n"
            "  return value;\n"
            "}\n"
            "int main(void) {\n"
            f"  int value = case_{ident}();\n"
            '  printf("VR_RET=%d\\n", value);\n'
            "  return 0;\n"
            "}\n")


def _witness(ident):
    return {"id": ident, "scenario_tag": "tag_" + ident,
            "source": _source(ident),
            "execution": {"mode": "argv", "trigger_args": [], "benign_args": [[]],
                          "target_op": "case_" + ident, "oracle": "ubsan_asan"},
            "model_hints": {}}


def test_anonymize_witness_source_strips_comments_and_renames_target():
    from varyroot_v2.stage_b.blind_eval import anonymize_witness_source
    source = ('const char *url = "https://example/a/*keep*/"; // W+ case_w_pos_1\n'
              "char slash = '/'; /* W+\ncase_w_pos_1 */\n"
              "int case_w_pos_1(void) { return 1; }\n"
              "// trailing comment without newline")
    result = anonymize_witness_source(source, target_function="case_w_pos_1")
    assert result.count("\n") == source.count("\n")
    assert '"https://example/a/*keep*/"' in result
    assert "W+" not in result
    assert "case_w_pos_1" not in result
    assert "int target_fn(void)" in result
    assert "trailing comment" not in result
    assert anonymize_witness_source("int x; /* unclosed\ncomment", target_function="x").count("\n") == 1
    with pytest.raises(ValueError, match="^invalid_target_function$"):
        anonymize_witness_source(source, target_function="")


def test_blind_evaluate_hypothesis_prompt_contains_zero_labels_or_ids():
    from varyroot_v2.stage_b.blind_eval import blind_evaluate_hypothesis
    version = {**_versions()[0], "distinguishing_scenario": "SECRET_SCENARIO",
               "initial_prediction": "safe", "witness_id": "SECRET_WITNESS",
               "scenario_tag": "SECRET_TAG", "mechanical_axis": "SECRET_AXIS",
               "static_expectation": "SECRET_EXPECTATION", "truth": "SECRET_TRUTH",
               "prior_outcomes": "SECRET_PRIOR", "covered_axes": "SECRET_COVERED"}
    class Client:
        def __init__(self):
            self.messages = []
        def ask(self, messages, *, max_tokens):
            assert max_tokens == 123
            self.messages.append(messages)
            return {"cited_clause_id": "c1", "verdict": "safe"}
    client = Client()
    result = blind_evaluate_hypothesis(client, version,
        _source("w_pos_1") + "// SECRET_WITNESS SECRET_TAG SECRET_AXIS\n",
        target_function="case_w_pos_1", max_tokens=123)
    assert result == {"hypothesis_id": "H1@v1", "hypothesis_sha256": "sha-one",
                      "cited_clause_id": "c1", "verdict": "safe"}
    prompt = json.dumps(client.messages)
    for secret in ("H1@v1", "sha-one", "SECRET_SCENARIO", "SECRET_WITNESS",
                   "SECRET_TAG", "SECRET_AXIS", "SECRET_EXPECTATION", "SECRET_TRUTH",
                   "SECRET_PRIOR", "SECRET_COVERED", "case_w_pos_1", '"truth"'):
        assert secret not in prompt
    assert "scope-one" in prompt and "first rule" in prompt and "target_fn" in prompt
    class CapClient:
        def ask(self, messages, *, max_tokens):
            raise BudgetCapReached("budget_cap_reached")
    with pytest.raises(BudgetCapReached):
        blind_evaluate_hypothesis(CapClient(), version, _source("w_pos_1"),
                                  target_function="case_w_pos_1")


def test_b1_preregistration_uses_blind_evaluator_not_proposer_predictions(tmp_path):
    from varyroot_v2.stage_b.witness_gen import generate_and_preregister
    versions = _versions()
    seed = {"assumptions": [], "harness_before": "", "harness_after": ""}
    class Client:
        def __init__(self, opposed):
            self.opposed = opposed
            self.blind_calls = 0
        def ask(self, messages, *, max_tokens):
            prompt = messages[0]["content"]
            if "witnesses:" in prompt:
                items = [_witness("a"), _witness("b")]
                items[0]["predictions"] = [{"hypothesis_id": "H1@v1", "verdict": "vulnerable"}]
                return {"witnesses": items}
            self.blind_calls += 1
            return {"cited_clause_id": "c1" if "scope-one" in prompt else "c2",
                    "verdict": "safe" if not self.opposed or "scope-one" in prompt else "vulnerable"}
    client = Client(True)
    prereg = generate_and_preregister(client, 1, tmp_path / "good", versions,
        {v["id"] for v in versions}, seed, set(), set(), 1024)
    assert client.blind_calls == 4
    assert {p["verdict"] for p in prereg["witnesses"][0]["predictions"]} == {"safe", "vulnerable"}
    assert prereg["witnesses"][0]["predictions"][0]["hypothesis_sha256"] == "sha-one"
    seen_tags, seen_hashes, seen_ids = set(), set(), set()
    client = Client(False)
    with pytest.raises(ValueError, match="^no_opposing_prediction$"):
        generate_and_preregister(client, 1, tmp_path / "bad", versions,
            {v["id"] for v in versions}, seed, seen_tags, seen_hashes, 1024,
            seen_ids=seen_ids)
    assert client.blind_calls == 4
    assert not (tmp_path / "bad" / "round_1_prereg.json").exists()
    assert not seen_tags and not seen_hashes and not seen_ids


def test_revise_runs_blind_replay_and_tracks_multi_round_derived_from_ids():
    from varyroot_v2.stage_b.calibrator import revise
    versions = _versions()
    observations = [
        {"witness_id": "p", "static_expectation": "alert", "mechanical_axis": "positive",
         "target_function": "case_p"},
        {"witness_id": "n", "static_expectation": "quiet", "mechanical_axis": "negative",
         "target_function": "case_n"},
    ]
    sources = {"p": "int case_p(void) { return 1; }", "n": "int case_n(void) { return 0; }"}
    class Client:
        def __init__(self, wrong=False):
            self.prompts = []
            self.wrong = wrong
        def ask(self, messages, *, max_tokens):
            prompt = messages[0]["content"]
            self.prompts.append(prompt)
            if "Return JSON object with hypothesis:" in prompt:
                return {"hypothesis": {"scope": "revised", "clauses": [
                    {"clause_id": "rev.c1", "text": "revised rule"}],
                    "predictions": [{"witness_id": "p", "verdict": "safe"}]}}
            return {"cited_clause_id": "rev.c1",
                    "verdict": "safe" if self.wrong or "return 0" in prompt else "vulnerable"}
    log = [{"hypothesis_id": "H1@v1"}, {"hypothesis_id": "H2@v1"}]
    client = Client()
    first = revise(client, versions, observations, 1024, sources_by_id=sources,
                   falsification_log=log)
    assert first["derived_from_ids"] == ["H1@v1", "H2@v1"]
    assert first["parent_id"] is None
    assert [r["matched"] for r in first["replay_results"]] == [True, True]
    assert "witness_id" not in client.prompts[0] and "return 1" not in client.prompts[0]
    frozen = {k: v for k, v in first.items() if k not in {"sha256", "replay_results"}}
    assert first["sha256"] == hashlib.sha256(json.dumps(
        frozen, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    second = revise(Client(), versions + [first], observations, 1024,
                    sources_by_id=sources, falsification_log=log + [{"hypothesis_id": "H_rev@v1"}])
    assert second["id"] == "H_rev@v2"
    assert second["derived_from_ids"] == ["H_rev@v1"]
    assert second["parent_id"] == "H_rev@v1"
    with pytest.raises(ValueError, match="^missing_witness_source:p$"):
        revise(Client(), versions, observations, 1024, sources_by_id={"n": sources["n"]})
    with pytest.raises(ValueError, match="^revision_blind_replay_failed:wrong=p$"):
        revise(Client(wrong=True), versions, observations, 1024, sources_by_id=sources)


def _pipeline_context(tmp_path):
    tmp_path.mkdir(parents=True, exist_ok=True)
    before = tmp_path / "before.c"
    after = tmp_path / "after.c"
    before.write_text(_source("seedp"))
    after.write_text(_source("seedn"))
    return {"seed": {"seed_id": "s", "family": "npd", "assumptions": []},
            "paths": {"before": before, "after": after}, "versions": _versions(),
            "alive": {"H1@v1", "H2@v1"}, "seen_ast": set(),
            "observations": [
                {"witness_id": "w_seed_pos", "static_expectation": "alert",
                 "scenario_tag": "seed_before", "mechanical_axis": "direct_unguarded",
                 "counts_for_axis_gate": True},
                {"witness_id": "w_seed_neg", "static_expectation": "quiet",
                 "scenario_tag": "seed_after", "mechanical_axis": "early_return_guard",
                 "counts_for_axis_gate": True}]}


def test_stage_b_pipeline_records_failed_round_receipt_pre_and_post_prereg(tmp_path, monkeypatch):
    from varyroot_v2.stage_b import pipeline
    class Client:
        calls = 0
        spent = 0.0
    for stage in ("pre", "post"):
        context = _pipeline_context(tmp_path / stage)
        monkeypatch.setattr(pipeline, "load_intake", lambda _, c=context: c)
        out = tmp_path / stage / "out"
        def generate(*args, **kwargs):
            if stage == "pre":
                raise ValueError("invalid_witness_id")
            prereg = {"round": 1, "mode": "disambiguate", "prereg_sha256": "locked",
                      "witnesses": [_witness("a")]}
            out.mkdir(parents=True, exist_ok=True)
            (out / "round_1_prereg.json").write_text(json.dumps(prereg))
            return prereg
        monkeypatch.setattr(pipeline, "generate_and_preregister", generate)
        monkeypatch.setattr(pipeline, "adjudicate", lambda *a, **k: (_ for _ in ()).throw(ValueError("adjudicate_failed")))
        result = pipeline.run(tmp_path / "seed.json", out, Client(), max_rounds=1)
        receipts = result["hypotheses_and_predictions"]["rounds"]
        assert len(receipts) == 1 and receipts[0]["round"] == 1
        assert receipts[0]["status"] == "error"
        if stage == "pre":
            assert receipts[0]["prereg_sha256"] is None
            assert not (out / "round_1_prereg.json").exists()
        else:
            assert receipts[0]["prereg_sha256"] == json.loads(
                (out / "round_1_prereg.json").read_text())["prereg_sha256"]
            assert receipts[0]["witness_ids"] == ["a"]


def test_stage_b_pipeline_post_apply_round_revision_failure_emits_single_error_receipt(tmp_path, monkeypatch):
    from varyroot_v2.stage_b import pipeline
    context = _pipeline_context(tmp_path)
    monkeypatch.setattr(pipeline, "load_intake", lambda _: context)
    out = tmp_path / "out"
    def generate(*args, **kwargs):
        prereg = {"round": 1, "mode": "disambiguate", "prereg_sha256": "locked",
                  "witnesses": [_witness("a")]}
        (out / "round_1_prereg.json").write_text(json.dumps(prereg))
        return prereg
    def eliminate(prereg, observations, alive, log):
        alive.clear()
        return ["H1@v1", "H2@v1"]
    monkeypatch.setattr(pipeline, "generate_and_preregister", generate)
    monkeypatch.setattr(pipeline, "adjudicate", lambda ident, *a, **k:
        {"witness_id": ident, "static_expectation": "alert", "mechanical_axis": "direct_unguarded",
         "counts_for_axis_gate": True})
    monkeypatch.setattr(pipeline, "apply_round", eliminate)
    monkeypatch.setattr(pipeline, "_revise_with_retry", lambda *a, **k: (_ for _ in ()).throw(ValueError("revision_failed")))
    class Client:
        calls = 0
        spent = 0.0
    result = pipeline.run(tmp_path / "seed.json", out, Client(), max_rounds=1)
    receipts = result["hypotheses_and_predictions"]["rounds"]
    assert receipts == [{"round": 1, "mode": "disambiguate", "status": "error",
                         "prereg_sha256": "locked", "witness_ids": ["a"],
                         "falsified": ["H1@v1", "H2@v1"], "error": "ValueError:revision_failed"}]
