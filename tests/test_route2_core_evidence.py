import ast
from pathlib import Path
import pytest

from varyroot_v2.core.schemas import ALLOWED_CONTRACT_HOOKS

ROOT = Path(__file__).resolve().parents[1]
SCOPE = {'language':'c','std':'c11','tool':'CBMC','tool_version':'5.95.1','unwind_bound':12,'unwinding_assertions':True,'timeout_s':20,'flags':[],'model_assumptions':[]}

def ev(method='bmc_cbmc',outcome='verified_within_bound',status='ok',**extra):
    from varyroot_v2.core.evidence import make_tool_evidence
    return make_tool_evidence(origin='counterfactual_witness',method=method,outcome=outcome,scope=dict(SCOPE),execution_status=status,**extra)

def test_evidence_rejects_tool_error_in_outcome():
    for bad in ('tool_error','build_or_exec_error'):
        with pytest.raises(ValueError): ev(outcome=bad)

def test_fuse_c11_dual_bmc_agreement_and_missing_second_bmc_fail_closed():
    from varyroot_v2.core.evidence import fuse_evidences
    x=fuse_evidences([ev(),ev('bmc_esbmc')],language='c',std='c11')
    assert x['fused_evidence']['outcome']=='verified_within_bound' and x['can_certify_w_neg'] and x['can_promote_calibrated']
    assert set(x['fused_evidence'])=={'origin','method','outcome','scope'}
    y=fuse_evidences([ev()],language='c',std='c11')
    assert y['fused_evidence']['outcome']=='undetermined' and not y['can_certify_w_neg'] and y['abstention_reason']=='missing_second_bmc'

def test_fuse_c11_unwinding_disagreement_blocks_single_bmc_degraded():
    from varyroot_v2.core.evidence import fuse_evidences
    x=fuse_evidences([ev(),ev('bmc_esbmc','undetermined','ok',unwinding_failed=True,abstention_reason='unwinding_assertion_failed')],language='c',std='c11')
    assert x['fused_evidence']['outcome']=='undetermined' and not x['can_certify_w_neg'] and not x['degraded']
    assert x['abstention_reason']=='unwinding_disagreement'

def test_fuse_c11_timeout_blocks_single_bmc_degraded():
    from varyroot_v2.core.evidence import fuse_evidences
    x=fuse_evidences([ev(),ev('bmc_esbmc','undetermined','timeout')],language='c',std='c11')
    assert x['fused_evidence']['outcome']=='undetermined' and not x['can_certify_w_neg'] and x['abstention_reason']=='bmc_timeout_disagreement'

def test_fuse_c11_parse_error_allows_degraded_with_flag():
    from varyroot_v2.core.evidence import fuse_evidences
    x=fuse_evidences([ev(),ev('bmc_esbmc','undetermined','parse_error')],language='c',std='c11')
    assert x['fused_evidence']['outcome']=='verified_within_bound' and x['degraded'] and x['can_certify_w_neg']
    assert x['abstention_reason']=='single_bmc_degraded'

def test_fuse_direct_conflict_fails_closed():
    from varyroot_v2.core.evidence import fuse_evidences
    for other in (ev('bmc_esbmc','counterexample_found'),ev('dynamic_sanitizer_replay','crash_reproduced')):
        x=fuse_evidences([ev(),other],language='c',std='c11')
        assert x['fused_evidence']['outcome']=='undetermined' and x['conflict']
        assert not x['can_certify_w_neg'] and not x['can_certify_w_pos']

def test_fuse_fuzz_no_cex_never_certifies_w_neg_or_calibrated():
    from varyroot_v2.core.evidence import fuse_evidences
    x=fuse_evidences([ev(outcome='undetermined',status='timeout'),ev('bmc_esbmc','undetermined','parse_error'),ev('fuzz_libfuzzer_asan_ubsan','no_counterexample_within_budget')],language='c',std='c11')
    assert x['fused_evidence']['outcome']=='no_counterexample_within_budget'
    assert not x['can_certify_w_neg'] and not x['can_promote_calibrated']

def test_roles_match_allowed_contract_hooks_without_family_import():
    from varyroot_v2.core.roles import GENERIC_API_ROLES, validate_role_names, get_role_signature
    assert len(GENERIC_API_ROLES)==13 and set(GENERIC_API_ROLES)<=ALLOWED_CONTRACT_HOOKS
    assert validate_role_names(['customAllocCall'])==('customAllocCall',)
    assert get_role_signature('customAllocCall')
    with pytest.raises(ValueError): validate_role_names(['unknownRole'])

def test_languages_roles_evidence_verifier_have_zero_family_dependency():
    for rel in ('varyroot_v2/core/languages.py','varyroot_v2/core/roles.py','varyroot_v2/core/evidence.py','varyroot_v2/stage_b/verifier.py'):
        body=(ROOT/rel).read_text()
        assert body.strip(), rel
        tree=ast.parse(body)
        imports=[]
        for node in ast.walk(tree):
            if isinstance(node,ast.Import): imports.extend(a.name for a in node.names)
            if isinstance(node,ast.ImportFrom): imports.append(node.module or '')
        assert not any('families' in x or 'stage_b.proofs' in x for x in imports),rel

def test_route2_spec_doc_contains_all_locked_sections():
    text=(ROOT/'docs/ROUTE2_SPEC.md').read_text()
    for token in ('Family-label-free','Family-specific-rule-free','tool_evidences','fused_evidence','single_bmc_degraded','unwinding_disagreement','provisional_survivor','ambiguous_boundary','vr_sink_reachable_probe','invalid_witness_setup','RQ1','RQ2','RQ3','RQ4','confirmed_real_defect','confirmed_same_root_cause'):
        assert token in text
    assert 'timeout -> single_bmc_degraded' not in text


def test_wave1_fault_properties_compatible_assertion_other_exact_only():
    from varyroot_v2.core.evidence import fault_properties_compatible
    for seed,witness in [('assertion_or_other','null_deref'),
                         ('bounds_overflow','assertion_or_other'),
                         ('assertion_or_other','arithmetic_overflow')]:
        assert not fault_properties_compatible(seed,witness)
    assert fault_properties_compatible('assertion_or_other','assertion_or_other')
    assert fault_properties_compatible('null_deref','invalid_or_uninit_ptr')


def test_closure_roles_match_stage_d_kind_map_and_keep_legacy_schema():
    from varyroot_v2.core.roles import GENERIC_API_ROLES, validate_role_names
    from varyroot_v2.stage_d.contract_overlay import KIND_MAP
    mapped={role for roles in KIND_MAP.values() for role in roles}
    assert len(mapped)==13 and set(GENERIC_API_ROLES)==mapped
    assert len(ALLOWED_CONTRACT_HOOKS)==17
    for role in ('customNullableOutputValue','customNonnullArgument',
                 'customMoveConsumeCall','customOwnerInvalidateCall'):
        with pytest.raises(ValueError,match='unknown_contract_role'):
            validate_role_names([role])


def test_closure_unsigned_overflow_with_spaces_classifies_arithmetic():
    from varyroot_v2.core.evidence import classify_native_fault_property
    assert classify_native_fault_property('ubsan:unsigned integer overflow: 2147483648 * 4 cannot be represented in type unsigned int')=='arithmetic_overflow'
    assert classify_native_fault_property('SUMMARY: unsigned-integer-overflow')=='arithmetic_overflow'
    assert classify_native_fault_property('runtime error: unsigned-integer overflow')=='arithmetic_overflow'
