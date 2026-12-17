# Patch-Driven Calibration & Evaluation Specification

## 1. Priors and Evidence Boundaries

Three distinct architectural properties are enforced at different thresholds:

- **Family-label-free**: Input patches carry no predefined bug-family label.
- **No per-family AST proofs**: Witness calibration relies on language-level formal verification and dynamic replay rather than handwritten family-specific AST proof scripts.
- **Family-specific-rule-free**: Verified via automated code and prompt audits confirming zero hidden family-specific rules or identifiers in patch-driven modules.

Shared general-purpose priors consist strictly of the C11/C++17 compilers, CodeQL 2.27.2, CBMC 5.95.1, ESBMC 8.9.0, libFuzzer/ASan/UBSan, and the generic cross-project API semantic roles in `core/roles.py`.

## 2. Four-Dimensional Orthogonal Evidence and Execution Status

Every evidence record stores four orthogonal fields (`origin`, `method`, `outcome`, `scope`), while `execution_status` is stored separately. `evidence_outcome` never contains `tool_error` or `build_or_exec_error`; execution failures are recorded in `execution_status` with `outcome="undetermined"`.

Each witness retains its raw `tool_evidences` list alongside a separate `fused_evidence` summary without overwriting per-tool outputs. The Stage A post-fix execution is recorded strictly as a dynamic anchor (`origin="seed_after"`, `method="dynamic_sanitizer_replay"`, `outcome="clean_run_observed"`), never as a formal proof.

## 3. Layered Adjudication and Conflict Fusion

- **C11**: Dual bounded model checking with CBMC and ESBMC (`--multi-property`).
- **C++17**: Bounded model checking with ESBMC (`--multi-property`).
- **Fuzzing fallback**: `libFuzzer + ASan/UBSan` runs only when all BMC tools abstain due to capability boundaries (`timeout`, `parse_error`, `exec_error`, `unwinding_assertion_failed`) with no decisive verdict, no `vacuous_unreachable_sink`, no `invalid_witness_setup`, and no direct conflict.

Direct conflicts between BMC `verified_within_bound` and any counterexample (`counterexample_found` or `crash_reproduced`) fuse fail-closed to `outcome="undetermined"` with `conflict=True`.

For C11 dual-BMC fusion:
- One-sided verification paired with unwinding failure on the other tool yields `unwinding_disagreement` (no certification).
- One-sided verification paired with timeout on the other tool yields `bmc_timeout_disagreement` (no certification; never degraded).
- A missing second BMC record yields `missing_second_bmc`.
- `single_bmc_degraded` is permitted only when the peer tool explicitly fails with `parse_error`, `build_error`, or `exec_error` and reports neither a counterexample nor an unwinding failure.
- Fuzzing `no_counterexample_within_budget` never certifies `W-` and never promotes a hypothesis to `calibrated`.

## 4. Stage B State Machine and Downstream Gates

Stage B terminates in one of four explicit states:
- `calibrated`: Unique surviving hypothesis passed prospective positive and negative boundary stress tests.
- `provisional_survivor`: Unique surviving hypothesis whose stress tests abstained due to tool or budget limits (blocked from main-line freezing; permitted only in explicit ablation runs).
- `ambiguous_boundary`: Two or more hypotheses survive, split by `ambiguous_reason` into `no_distinguishing_witness_found` vs `tool_or_budget_exhausted`.
- `all_falsified`: All hypotheses were falsified and bounded revision did not yield a consistent replacement.

When prospective stress testing falsifies the surviving hypothesis, it is eliminated and enters bounded revision (falling through to `all_falsified` if revision fails), never `provisional_survivor`.

## 5. Anti-Vacuity Reachability (W-) and Attribution Gates (W+)

- Witness sources must not contain verifier intrinsics (`__CPROVER_`, `__ESBMC_`, `__VERIFIER_`, `VR_ASSUME`, `nondet_`); symbolic drivers are generated deterministically by Python.
- After a bounded proof passes, an anti-vacuity reachability probe (`vr_sink_reachable_probe`) is inserted immediately before `sink_line`; if the probe does not fail, the proof is rejected as `vacuous_unreachable_sink`.
- `W+` counterexamples are accepted only when a real safety violation attributes to `target_fn` at the declared `sink_line` with a compatible native fault property. Driver-layer, `main`, or off-line crashes are classified as `invalid_witness_setup` and never eliminate hypotheses.

## 6. Research Questions and Independent Evaluation Protocol

- **RQ1**: Report both internal calibration statistics and independent held-out reference-boundary consistency.
- **RQ2**: Evaluate state-machine behavior and controlled ablations (`budget_matched_q0`, `no_hypcal`, `no_wneg`, and `provisional_survivor`).
- **RQ3**: Compare head-to-head against the family-guided baseline on shared tasks and evaluate out-of-catalog novel-mechanism generalization.
- **RQ4**: Measure cross-project transfer, verification precision, and runtime/cost on unseen repositories.

Development corpora, clean-background corpora, and independent evaluation corpora are deduplicated across repositories, forks, commits, and vendored sources, and evaluation manifests are frozen prior to evaluation without back-tuning. Static audit sampling exhaustively audits packs with `<= 30` findings and samples `30` findings using a fixed preregistered seed otherwise. Ground-truth tables report `confirmed_real_defect` and `confirmed_same_root_cause` separately alongside ground-truth coverage, conditional precision, and full-denominator precision intervals `[TP/Total, (TP+Inc)/Total]`.
