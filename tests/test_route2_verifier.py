import pytest
from varyroot_v2.stage_b import verifier as v

NULL_PARAMS=[{'name':'p','type':'int *','nullable':True,'array_len':4,'min':0,'max':3}]
INT_PARAMS=[{'name':'x','type':'int','min':-8,'max':8}]
SAFE_C='\n'.join(('#include <stddef.h>','int target_fn(int *p) {','    if (!p) return -1;','    return *p;','}'))+'\n'
FLAWED_C='\n'.join(('#include <stddef.h>','int target_fn(int *p) {','    int marker=0;','    if (!p) marker=1;','    return *p;','}'))+'\n'
DEAD_C='\n'.join(('#include <stddef.h>','int target_fn(int *p) {','    if (1) return -1;','    return *p;','}'))+'\n'
CPP_SAFE='\n'.join(('#include <memory>','#include <utility>','int target_fn(int x) {','    auto owner=std::make_unique<int>(x);','    auto moved=std::move(owner);','    if (!moved) return -1;','    return *moved;','}'))+'\n'
CPP_FLAWED='\n'.join(('#include <memory>','#include <utility>','int target_fn(int x) {','    auto owner=std::make_unique<int>(x);','    auto moved=std::move(owner);','    return *owner;','}'))+'\n'
VIEW_SAFE='\n'.join(('#include <string>','#include <string_view>','int target_fn(int x) {','    std::string owner=std::string(40,\'A\')+std::to_string(x);','    std::string_view view=owner;','    return (int)view[0];','}'))+'\n'
VIEW_FLAWED='\n'.join(('#include <string>','#include <string_view>','int target_fn(int x) {','    std::string_view view=std::string(40,\'A\')+std::to_string(x);','    return (int)view[0];','}'))+'\n'

def test_hygiene_rejects_verifier_intrinsics():
    for token in ('__CPROVER_assume(0);','__ESBMC_assume(0);','__VERIFIER_assume(0);','VR_ASSUME(0);','nondet_int();'):
        with pytest.raises(ValueError,match='forbidden_verifier_intrinsic'): v.validate_witness_source_hygiene('int target_fn(void) { '+token+' return 0; }')
    v.validate_witness_source_hygiene('/* VR_ASSUME(0) */ int target_fn(void) { const char *s="nondet_int()"; // __CPROVER_assume(0)\n return s[0]; }')

def test_attribution_rejects_driver_crash_as_invalid_witness_setup():
    cb='driver_bmc.c function main\n[main.pointer_dereference.1] line 8 dereference failure: pointer NULL: FAILURE\nVERIFICATION FAILED\n'
    r=v.attribute_bmc_failures(v.parse_cbmc_output(cb),target_function='target_fn',sink_line=4,target_filename='target.c')
    assert r['execution_status']=='invalid_witness_setup' and r['outcome']=='undetermined' and not r.get('can_certify_w_pos',False)
    asan='ERROR: AddressSanitizer: heap-use-after-free\n    #0 0x1 in LLVMFuzzerTestOneInput driver_fuzz.c:8:3\nfreed by thread T0 here:\n    #1 0x2 in target_fn target.c:4:3\n'
    f=v.parse_libfuzzer_output(77,'',asan,target_function='target_fn',sink_line=4,target_filename='target.c')
    assert f['execution_status']=='invalid_witness_setup' and f['outcome']=='undetermined' and not f.get('can_certify_w_pos',False)

def test_verifier_missing_binary_fails_closed(monkeypatch):
    monkeypatch.setattr(v,'get_cbmc_bin',lambda:None)
    monkeypatch.setattr(v,'get_esbmc_bin',lambda:None)
    x=v.verify_counterfactual_witness(SAFE_C,target_function='target_fn',sink_line=4,params=NULL_PARAMS,enable_fuzz_fallback=False)
    assert not x['can_certify_w_neg'] and x['fused_evidence']['outcome']=='undetermined'
    assert all(e['execution_status']=='exec_error' and e['outcome']=='undetermined' and e['abstention_reason']=='tool_binary_missing' for e in x['tool_evidences'])

@pytest.mark.linux_toolchain
def test_real_c11_safe_guarded_passes_dual_bmc_and_reachability():
    x=v.verify_counterfactual_witness(SAFE_C,target_function='target_fn',sink_line=4,params=NULL_PARAMS)
    assert [e['outcome'] for e in x['tool_evidences']]==['verified_within_bound','verified_within_bound']
    assert x['reachability']['reachable'] is True
    assert x['can_certify_w_neg'] and x['can_promote_calibrated']

@pytest.mark.linux_toolchain
def test_real_c11_flawed_unguarded_attributed_as_w_pos():
    x=v.verify_counterfactual_witness(FLAWED_C,target_function='target_fn',sink_line=5,params=NULL_PARAMS)
    assert [e['outcome'] for e in x['tool_evidences']]==['counterexample_found','counterexample_found']
    assert all(e.get('attributed')=='target_sink' for e in x['tool_evidences'])
    assert x['can_certify_w_pos']

@pytest.mark.linux_toolchain
def test_real_c11_vacuous_dead_sink_rejected_by_reachability_and_skips_fuzz():
    x=v.verify_counterfactual_witness(DEAD_C,target_function='target_fn',sink_line=4,params=NULL_PARAMS)
    assert x['fused_evidence']['outcome']=='undetermined' and not x['can_certify_w_neg']
    assert any(e['execution_status']=='vacuous_unreachable_sink' for e in x['tool_evidences'])
    assert all(e['method']!='fuzz_libfuzzer_asan_ubsan' for e in x['tool_evidences'])

@pytest.mark.linux_toolchain
def test_real_cpp17_unique_ptr_pair_verified_by_esbmc_multi_property():
    safe=v.verify_counterfactual_witness(CPP_SAFE,target_function='target_fn',sink_line=7,params=INT_PARAMS,language='c++',std='c++17')
    flaw=v.verify_counterfactual_witness(CPP_FLAWED,target_function='target_fn',sink_line=6,params=INT_PARAMS,language='c++',std='c++17')
    assert safe['tool_evidences'][0]['outcome']=='verified_within_bound' and safe['reachability']['reachable'] is True
    assert safe['can_certify_w_neg']
    assert flaw['tool_evidences'][0]['outcome']=='counterexample_found' and flaw['tool_evidences'][0].get('attributed')=='target_sink'
    assert flaw['can_certify_w_pos']

@pytest.mark.linux_toolchain
def test_real_cpp17_string_view_fallback_fuzz_catches_flawed_without_certifying_safe():
    safe=v.verify_counterfactual_witness(VIEW_SAFE,target_function='target_fn',sink_line=6,params=INT_PARAMS,language='c++',std='c++17')
    flaw=v.verify_counterfactual_witness(VIEW_FLAWED,target_function='target_fn',sink_line=5,params=INT_PARAMS,language='c++',std='c++17')
    assert any(e['method']=='fuzz_libfuzzer_asan_ubsan' for e in safe['tool_evidences'])
    assert safe['tool_evidences'][-1]['outcome']=='no_counterexample_within_budget'
    assert not safe['can_certify_w_neg'] and not safe['can_promote_calibrated']
    assert flaw['tool_evidences'][-1]['method']=='fuzz_libfuzzer_asan_ubsan'
    assert flaw['tool_evidences'][-1]['outcome']=='counterexample_found' and flaw['tool_evidences'][-1].get('attributed')=='target_sink'
    assert flaw['can_certify_w_pos']


@pytest.mark.linux_toolchain
def test_closure_unsigned_wraparound_dual_bmc_flags_and_fault_agreement(tmp_path,monkeypatch):
    source='unsigned int wrap_mul(unsigned int a, unsigned int b) {\n    return a * b;\n}\n'
    params=[{'name':'a','type':'unsigned int','min':0,'max':4294967295},
            {'name':'b','type':'unsigned int','min':0,'max':4294967295}]
    flags=['-fsanitize=address,undefined,unsigned-integer-overflow']
    result=v.verify_counterfactual_witness(source,target_function='wrap_mul',sink_line=2,
        params=params,sanitizer_flags=flags,expected_fault_property='arithmetic_overflow',
        enable_fuzz_fallback=False,timeout_s=60)
    rows=result['tool_evidences']
    assert [r['method'] for r in rows]==['bmc_cbmc','bmc_esbmc']
    assert all('--unsigned-overflow-check' in r['scope']['flags'] for r in rows)
    assert all(r['outcome']=='counterexample_found' and r['fault_property']=='arithmetic_overflow' for r in rows)
    assert result['can_certify_w_pos'] and not result['conflict']
    for method in ('bmc_cbmc','bmc_esbmc'):
        assert '--unsigned-overflow-check' not in v._bmc_command(method,tmp_path/'driver_bmc.c','c11',12)[1]
    root=tmp_path/'fuzz'; root.mkdir(); (root/'target.c').write_text(source)
    calls=[]
    def fake_invoke(command,cwd,timeout_s,env):
        calls.append(command)
        return {'command':command,'exit_code':1,'stdout':'','stderr':'build error','timed_out':False}
    monkeypatch.setattr(v,'_invoke',fake_invoke)
    fuzz=v._run_fuzz(root,'target.c','wrap_mul',2,params,'c11','counterfactual_witness',
        20,1,sanitizer_flags=flags+['-ftrivial-auto-var-init=pattern'])
    assert '-fsanitize=unsigned-integer-overflow' in fuzz['scope']['flags']
    assert '-ftrivial-auto-var-init=pattern' in fuzz['scope']['flags']
    assert len(calls)==1
