"""Orthogonal tool evidence and conservative Route 2 fusion."""

ALLOWED_ORIGINS = frozenset({'seed_before', 'seed_after', 'counterfactual_witness', 'prospective_stress_witness'})
ALLOWED_METHODS = frozenset({'dynamic_sanitizer_replay', 'bmc_cbmc', 'bmc_esbmc', 'fuzz_libfuzzer_asan_ubsan', 'fused_layered'})
ALLOWED_EXECUTION_STATUSES = frozenset({'ok', 'timeout', 'parse_error', 'build_error', 'exec_error', 'invalid_witness_setup', 'vacuous_unreachable_sink'})
ALLOWED_EVIDENCE_OUTCOMES = frozenset({'crash_reproduced', 'clean_run_observed', 'verified_within_bound', 'counterexample_found', 'no_counterexample_within_budget', 'undetermined'})
ALLOWED_INFERENCE_STATUSES = frozenset({'calibrated', 'provisional_survivor', 'ambiguous_boundary', 'all_falsified'})
ALLOWED_AMBIGUOUS_REASONS = frozenset({'no_distinguishing_witness_found', 'tool_or_budget_exhausted'})
DEGRADABLE_EXEC_STATUSES = frozenset({'parse_error', 'build_error', 'exec_error'})
_SCOPE_KEYS = frozenset({'language', 'std', 'tool', 'tool_version', 'unwind_bound', 'unwinding_assertions', 'timeout_s', 'flags', 'model_assumptions'})
_RECORD_KEYS = frozenset({'origin', 'method', 'outcome', 'scope', 'execution_status'})


def make_tool_evidence(*, origin, method, outcome, scope, execution_status, unwinding_failed=False, abstention_reason=None, **metadata):
    record = {'origin': origin, 'method': method, 'outcome': outcome, 'scope': scope,
              'execution_status': execution_status, 'unwinding_failed': unwinding_failed,
              'abstention_reason': abstention_reason}
    record.update(metadata)
    return validate_tool_evidence(record)


def validate_tool_evidence(record):
    if not isinstance(record, dict) or not _RECORD_KEYS <= record.keys():
        raise ValueError('invalid_tool_evidence')
    if (record['origin'] not in ALLOWED_ORIGINS or record['method'] not in ALLOWED_METHODS
            or record['outcome'] not in ALLOWED_EVIDENCE_OUTCOMES
            or record['execution_status'] not in ALLOWED_EXECUTION_STATUSES):
        raise ValueError('invalid_tool_evidence_enum')
    scope = record['scope']
    if not isinstance(scope, dict) or not _SCOPE_KEYS <= scope.keys():
        raise ValueError('invalid_evidence_scope')
    if not isinstance(record.get('unwinding_failed', False), bool):
        raise ValueError('invalid_unwinding_flag')
    if record.get('abstention_reason') is not None and not isinstance(record['abstention_reason'], str):
        raise ValueError('invalid_abstention_reason')
    if record['execution_status'] != 'ok' and record['outcome'] != 'undetermined':
        raise ValueError('execution_failure_must_abstain')
    if record['origin'] == 'seed_after' and (record['method'], record['outcome']) != ('dynamic_sanitizer_replay', 'clean_run_observed'):
        raise ValueError('seed_after_dynamic_anchor_only')
    return record


def fuse_evidences(tool_evidences, *, language, std=None, origin='counterfactual_witness'):
    rows = list(tool_evidences)
    for row in rows:
        validate_tool_evidence(row)
    if origin not in ALLOWED_ORIGINS:
        raise ValueError('invalid_origin')
    if language in ('c', 'c11'):
        language, std = 'c', std or 'c11'
    elif language in ('c++', 'c++17'):
        language, std = 'c++', std or 'c++17'
    else:
        raise ValueError('unsupported_language')
    if (language == 'c' and std != 'c11') or (language == 'c++' and std != 'c++17'):
        raise ValueError('unsupported_language_standard')
    scope = {'language': language, 'std': std, 'tools_invoked': [r['method'] for r in rows],
             'fusion_policy': 'route2_p25_v1'}

    def result(outcome='undetermined', *, w_neg=False, w_pos=False, degraded=False,
               conflict=False, reason=None):
        return {'tool_evidences': rows,
                'fused_evidence': {'origin': origin, 'method': 'fused_layered', 'outcome': outcome, 'scope': scope},
                'can_certify_w_neg': w_neg, 'can_certify_w_pos': w_pos,
                'can_promote_calibrated': w_neg, 'degraded': degraded,
                'conflict': conflict, 'abstention_reason': reason}

    if not rows:
        return result(reason='no_tool_evidence')
    invalid = next((r for r in rows if r['execution_status'] in ('invalid_witness_setup', 'vacuous_unreachable_sink')), None)
    if invalid:
        return result(reason=invalid.get('abstention_reason') or invalid['execution_status'])
    verified = any(r['outcome'] == 'verified_within_bound' for r in rows)
    counterexample = any(r['outcome'] in ('counterexample_found', 'crash_reproduced') for r in rows)
    if verified and counterexample:
        return result(conflict=True, reason='tool_conflict')
    if counterexample:
        return result('counterexample_found', w_pos=True)
    bmc = {r['method']: r for r in rows if r['method'] in ('bmc_cbmc', 'bmc_esbmc')}
    if verified:
        if language == 'c++':
            if bmc.get('bmc_esbmc', {}).get('outcome') == 'verified_within_bound':
                return result('verified_within_bound', w_neg=True)
            return result(reason='primary_bmc_not_verified')
        if len(bmc) < 2:
            return result(reason='missing_second_bmc')
        cbmc = bmc['bmc_cbmc']
        esbmc = bmc['bmc_esbmc']
        if cbmc['outcome'] == esbmc['outcome'] == 'verified_within_bound':
            return result('verified_within_bound', w_neg=True)
        other = esbmc if cbmc['outcome'] == 'verified_within_bound' else cbmc
        if other.get('unwinding_failed', False):
            return result(reason='unwinding_disagreement')
        if other['execution_status'] == 'timeout':
            return result(reason='bmc_timeout_disagreement')
        if other['outcome'] == 'undetermined' and other['execution_status'] in DEGRADABLE_EXEC_STATUSES:
            return result('verified_within_bound', w_neg=True, degraded=True, reason='single_bmc_degraded')
        return result(reason='bmc_undetermined_disagreement')
    if any(r['outcome'] == 'no_counterexample_within_budget' for r in rows):
        return result('no_counterexample_within_budget', reason='fuzz_no_counterexample_cannot_certify')
    return result(reason='all_tools_abstained')


NATIVE_FAULT_PROPERTIES = frozenset({
    'null_deref', 'bounds_overflow', 'use_after_free_or_invalid_free', 'div_by_zero',
    'arithmetic_overflow', 'invalid_or_uninit_ptr', 'memory_leak', 'assertion_or_other'
})


def classify_native_fault_property(text: str) -> str:
    import re
    value = text.lower()
    if re.search(r'heap-use-after-free|stack-use-after-scope|double-free|deallocated dynamic object|invalidated dynamic object|dead object', value):
        return 'use_after_free_or_invalid_free'
    if re.search(r'null pointer|pointer null|segv on unknown address 0x0{4,}', value):
        return 'null_deref'
    if re.search(r'buffer-overflow|array_bounds|array bounds|object bounds|out-of-bounds|out of bounds|array[^\n]*lower bound|array[^\n]*upper bound', value):
        return 'bounds_overflow'
    if re.search(r'division by zero|divide by zero|remainder by zero|modulo by zero|\bfpe\b', value):
        return 'div_by_zero'
    if re.search(r'signed integer overflow|unsigned[- ]integer[- ]overflow|arithmetic overflow|shift exponent', value):
        return 'arithmetic_overflow'
    if re.search(r'memory leak|leaksanitizer|forgotten memory', value):
        return 'memory_leak'
    if re.search(r'invalid pointer|pointer invalid|invalid integer address|uninitialized|0xaa|bad-free', value):
        return 'invalid_or_uninit_ptr'
    return 'assertion_or_other'


def fault_properties_compatible(seed_prop: str, witness_prop: str) -> bool:
    if seed_prop not in NATIVE_FAULT_PROPERTIES or witness_prop not in NATIVE_FAULT_PROPERTIES:
        raise ValueError('invalid_native_fault_property')
    if seed_prop == witness_prop:
        return True
    return {seed_prop, witness_prop} == {'null_deref', 'invalid_or_uninit_ptr'}
