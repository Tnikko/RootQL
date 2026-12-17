import sys

from varyroot_v2.stage_b.calibrator import _axis_ready, converged


def test_axis_threshold_defaults_and_explicit_four():
    observations=[
        {"static_expectation":side,"mechanical_axis":axis,
         "scenario_tag":f"{side}_{index}","counts_for_axis_gate":True}
        for side,axes in (
            ("alert",("direct_unguarded","non_exiting_check","conditional_rebind","nonnull_lib_sink")),
            ("quiet",("early_return_guard","dominating_outer_rebind","early_goto_guard","positive_branch_guard")))
        for index,axis in enumerate(axes)]
    assert _axis_ready(observations,"alert")
    assert _axis_ready(observations,"alert",min_axes=4)
    assert converged({"H"},observations,True,min_pos_axes=4,min_neg_axes=4)
    assert not converged({"H"},observations[:-1],True,min_pos_axes=4,min_neg_axes=4)


def test_stage_b_cli_passes_axis_thresholds(monkeypatch,capsys):
    from varyroot_v2 import __main__ as cli
    seen={}
    class DummyClient:
        calls=0
        spent=0.0
    monkeypatch.setattr(cli,"Client",lambda *args:DummyClient())
    def fake_run(seed,out,client,**kwargs):
        seen.update(kwargs)
        return {"status":"unresolved"}
    monkeypatch.setattr(cli,"run_stage_b",fake_run)
    monkeypatch.setattr(sys,"argv",["varyroot_v2","stage-b","--seed-bundle","seed.json",
        "--out","out","--key-path","dummy","--min-pos-axes","4","--min-neg-axes","4"])
    cli.main()
    assert seen["min_pos_axes"]==4
    assert seen["min_neg_axes"]==4
    assert seen["max_rounds"]==4


def test_witness_prompt_prioritizes_missing_new_axes():
    from varyroot_v2.stage_b.witness_gen import generate_and_preregister
    class Stop(Exception):
        pass
    class Client:
        def ask(self,messages,*,max_tokens):
            prompt=messages[0]["content"]
            for value in ("missing_for_w_pos", "missing_for_w_neg", "nonnull_lib_sink",
                          "early_goto_guard", "positive_branch_guard", "defensive_param_getter",
                          "library operation requiring a nonnull pointer",
                          "jumps to a label after the sink",
                          "confines the sink to the nonnull branch",
                          "same-file helper with its own defensive guard"):
                assert value in prompt
            assert "prioritize" in prompt.lower()
            raise Stop
    version={"id":"H1","scope":"C NPD","clauses":[{"clause_id":"C1","text":"x"}]}
    seed={"assumptions":[],"harness_before":"","harness_after":""}
    try:
        generate_and_preregister(Client(),1,"out",[version],{"H1"},seed,set(),set(),1024,
            covered_axes={"missing_for_w_pos":["nonnull_lib_sink"],
                          "missing_for_w_neg":["early_goto_guard","positive_branch_guard",
                                                "defensive_param_getter"]})
    except Stop:
        pass
    else:
        assert False,"client must stop before output"


def test_axis_ready_and_converged_ignore_axes_outside_family_catalog():
    from varyroot_v2.core.families import get_family
    profile = get_family("dbz")
    observations = [
        {"static_expectation": side, "mechanical_axis": axis,
         "scenario_tag": f"{side}_{index}", "counts_for_axis_gate": True}
        for side, axes in (
            ("alert", ("invented_axis", "direct_unguarded")),
            ("quiet", ("early_return_guard", "invented_axis")))
        for index, axis in enumerate(axes)]
    assert not converged({"H"}, observations, True, family="dbz")
    for side, axes in (("alert", sorted(profile.pos_axis_catalog)[:2]),
                       ("quiet", sorted(profile.neg_axis_catalog)[:2])):
        observations.extend({"static_expectation": side, "mechanical_axis": axis,
                             "scenario_tag": f"real_{side}_{index}",
                             "counts_for_axis_gate": True}
                            for index, axis in enumerate(axes))
    assert converged({"H"}, observations, True, family="dbz")
