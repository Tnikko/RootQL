from varyroot_v2.core.families import FAMILIES
from varyroot_v2.stage_c.scaffold import render_scaffold
from varyroot_v2.stage_c.synthesizer import run_synthesis
from varyroot_v2.stage_c import synthesizer


def test_family_metadata_and_scaffold(tmp_path):
    profile=FAMILIES["uaf_df"]
    assert profile.stem=="uafdf"
    assert profile.contract_hooks==("customFreeCall","customReallocCall")
    assert len(profile.pos_axis_catalog)==6
    assert len(profile.neg_axis_catalog)==5
    assert profile.probe_spec["sink_line"]==8
    scaffold=render_scaffold(tmp_path/"scaffold",
        {"contract_roles":["customFreeCall","customReallocCall"]},family="uaf_df")
    assert scaffold["synth_guidance"]==profile.synth_guidance
    assert "BasicBlock.getNode(int pos)" in scaffold["spec_card"]
    assert "AlignofOperator" in scaffold["spec_card"]
    for family, roles in (("npd", ["customNullableReturn"]),
                          ("uaf_df", ["customFreeCall"])):
        card=render_scaffold(tmp_path/("api_"+family),
            {"contract_roles":roles},family=family)["spec_card"]
        assert "QL reserved words" in card
        assert "Expr directly extends ControlFlowNode" in card
        assert "bb.getNode(int pos) = e.getUnconverted()" in card
        assert "Location provides getStartLine()/getStartColumn()/getEndLine()/getEndColumn()" in card
        assert "getStartOffset() is unavailable" in card


def test_synthesis_family_prompt_switch(tmp_path,monkeypatch):
    class Client:
        def __init__(self):
            self.prompts=[]
        def ask(self,messages,**kwargs):
            self.prompts.append(messages[0]["content"])
            return {"qll":"predicate test() { none() }"}
    monkeypatch.setattr(synthesizer.gates,"run_gates",lambda *args: {"gate5_probe":{}})
    context={"s0":{},"s_star":{},"sources":{},"by_id":{},
             "w_pos_ids":[],"w_neg_ids":[]}
    for family in ("npd","uaf_df"):
        scaffold=render_scaffold(tmp_path/family,
            {"contract_roles":["customNullableReturn"] if family=="npd"
             else ["customFreeCall"]},family=family)
        client=Client()
        run_synthesis(client,context,scaffold)
        assert client.prompts
        assert FAMILIES[family].synth_guidance in client.prompts[-1]
        if family=="npd":
            assert "Prefer GuardCondition.ensuresEq" in client.prompts[-1]
        else:
            assert "Prefer GuardCondition.ensuresEq" not in client.prompts[-1]
        if family=="uaf_df":
            assert "null-safe cleanup/free helpers" not in client.prompts[-1]
