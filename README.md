# RootQL

**RootQL** is a single-patch-driven, witness-calibrated CodeQL query synthesis and cross-project static analysis framework for **C11** and **C++17**.

Given a single historical bug-fix patch (`before`, `after`, and `patch.diff`) without predefined bug-family labels or family-specific proof rules, RootQL infers competing semantic safety boundaries, calibrates them through layered bounded model checking and fuzzing, synthesizes reusable project-agnostic CodeQL rule packs (`Q0` / `Q*`), scans unseen codebases via zero-LLM contract overlay discovery, and verifies reported alerts through line- and fault-property-aligned dynamic reproduction.

---

## Architecture Overview

```text
  Single Historical Bug-Fix Patch (before / after / patch.diff)
                                │
                                ▼
  ┌─────────────────────────────────────────────────────────────────────┐
  │ Stage A: Dynamic Sanitizer Observation & Competing Hypotheses       │
  │   Reproduce pre-fix failure & post-fix clean run; elicit S0 & H_i   │
  └─────────────────────────────┬───────────────────────────────────────┘
                                ▼
  ┌─────────────────────────────────────────────────────────────────────┐
  │ Stage B: Preregistered Witness Calibration & Layered Verification   │
  │   • C11: Dual BMC (CBMC 5.95.1 + ESBMC 8.9.0 --multi-property)      │
  │   • C++17: ESBMC 8.9.0 --multi-property                             │
  │   • Falsification-only fallback: libFuzzer + ASan/UBSan             │
  │   • Reachability probe (W-) & sink + fault-property alignment (W+)  │
  │   • Independent blind hypothesis evaluation & revision replay       │
  └─────────────────────────────┬───────────────────────────────────────┘
                                ▼
  ┌─────────────────────────────────────────────────────────────────────┐
  │ Stage C: Independent Q0 / Q* CodeQL Synthesis & Pack Freezing       │
  │   • Independent scaffolds (S0 vs S*) & mutually exclusive budgets   │
  │   • Clang AST literal hygiene, W+/W- gating, clean-background 0-FP  │
  │   • Contract-role overlay typechecking & SHA256SUMS pack freezing   │
  └─────────────────────────────┬───────────────────────────────────────┘
                                ▼
                  Frozen Reusable Rule Pack (SHA256SUMS)
                                │  (Zero LLM calls)
                                ▼
  ┌─────────────────────────────────────────────────────────────────────┐
  │ Stage D: Zero-LLM Cross-Project Overlay Discovery & Scanning        │
  │   Auto-bind target project wrappers; emit JSON, SARIF 2.1.0, & MD   │
  └─────────────────────────────┬───────────────────────────────────────┘
                                ▼  (Optional Verification)
  ┌─────────────────────────────────────────────────────────────────────┐
  │ Stage E: Provenance-Checked Triage & Dynamic Dual-Aligned Replay    │
  │   Verify S* provenance; align dynamic crash line & fault property   │
  └─────────────────────────────────────────────────────────────────────┘
```

### Core Guarantees

- **Family-label-free & family-specific-rule-free synthesis**: The patch-driven pipeline takes only the patch and language profile, with automated tests (`tests/test_route2_audit.py`) verifying zero imports of legacy per-family descriptors or AST proofs and zero hidden family-specific rules.
- **Layered verification with conservative fusion**: Formal counterexamples and bounded proofs are fused conservatively with anti-vacuity sink reachability checks; fuzzing serves strictly for falsification and never certifies `W-`.
- **Zero-LLM cross-project scanning**: Frozen rule packs adapt to unseen repositories at scan time via static CodeQL contract discovery and ephemeral overlays (`13` live semantic roles).
- **Provenance & isolation**: Master CodeQL database metadata is verified in `finally`, frozen packs carry `SHA256SUMS`, and Stage E verifies `S*` bundle/winner digests before triage.

---

## Environment Setup

### Prerequisites (Linux)

- **Python**: `>= 3.11`
- **Compilers & Sanitizers**: `clang-18`, `clang++-18`, `llvm-cov-18`, `libclang_rt.fuzzer`
- **Bounded Model Checkers**: `CBMC 5.95.1`, `ESBMC 8.9.0`
- **CodeQL CLI**: `2.27.2` (with `codeql/cpp-all: 12.2.0`)
- **Docker**: Build the minimal sandbox runtime image from [Dockerfile](Dockerfile)

Configure toolchain paths via environment variables:

```bash
export VARYROOT_CODEQL_DIR=/path/to/codeql-2.27.2
export ROOTQL_CBMC_BIN=/path/to/cbmc
export ROOTQL_ESBMC_BIN=/path/to/esbmc
export ROOTQL_CBMC_LD_LIBRARY_PATH=/path/to/cbmc/libs   # optional
```

Build the sandbox image:

```bash
docker build -t varyroot-sandbox:latest .
```

---

## Usage

### End-to-End & Stage-by-Stage Patch-Driven Commands

```bash
# End-to-end single-patch pipeline (Stage A -> B -> C, optional Stage D scan)
python3 -m varyroot_v2 route2-run --seed <seed_dir> --out <out_dir> \
    --key-path <api_key_file> --ablation-mode full --max-usd 1.80

# Stage-by-stage execution
python3 -m varyroot_v2 route2-stage-a --seed <seed_dir> --out <out_a> --key-path <api_key_file>
python3 -m varyroot_v2 route2-stage-b --seed-bundle <out_a>/seed_bundle.json --out <out_b> --key-path <api_key_file>
python3 -m varyroot_v2 route2-stage-c --calibration-bundle <out_b>/calibration_bundle.json \
    --out <out_c> --key-path <api_key_file> --ablation-mode full --per-track-max-usd 0.30

# Zero-LLM scan of an unseen repository using frozen rule packs
python3 -m varyroot_v2 scan --source-root <repo_dir> --packs-dir <packs_dir> --out <scan_out>

# Provenance-checked Stage E triage & dynamic dual-aligned verification
python3 -m varyroot_v2 route2-verify --findings <scan_out>/findings.json \
    --calibration-bundle <out_b>/calibration_bundle.json \
    --source-root <repo_dir> --out <verify_out> --key-path <api_key_file> --dynamic
```

### Running Tests

```bash
# Patch-driven test suite & architectural independence audits
python3 -m pytest tests/test_route2_core_evidence.py tests/test_route2_verifier.py \
    tests/test_route2_stage_a_b.py tests/test_route2_stage_c.py \
    tests/test_route2_stage_d_e.py tests/test_route2_audit.py -v

# Baseline regression suite
python3 -m pytest tests/test_family_registry.py tests/test_stage_c_synthesis.py \
    tests/test_stage_d_pipeline.py -v
```

Tests requiring Linux toolchains are marked with `@pytest.mark.linux_toolchain` and are automatically skipped on non-Linux hosts.

---

## Repository Layout

- `varyroot_v2/`: Core library and 5-stage pipeline (`core/`, `stage_a/`, `stage_b/`, `stage_c/`, `stage_d/`, `stage_e/`, `report.py`, `route2_pipeline.py`, `__main__.py`).
- `docs/ROUTE2_SPEC.md`: Methodology, orthogonal evidence model, multi-tool fusion rules, and evaluation protocol specification.
- `packs/`: Built-in verified baseline rule packs (`SHA256SUMS` integrity verified).
- `seeds/`: Built-in synthetic regression seed fixtures.
- `tests/`: Unit, integration, real-toolchain, and independence audit tests.
- `Dockerfile`: Minimal container runtime for offline CodeQL cells and isolated sanitizer binaries.
- `pyproject.toml`: Package metadata and `pytest` configuration.
