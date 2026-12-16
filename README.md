# RootQL

**RootQL** is a witness-calibrated CodeQL query synthesis and contract-aware cross-project static analysis framework for **C11** and **C++17** memory-safety and undefined-behavior bug families.

Given a single historical bug-fix commit (seed), RootQL synthesizes, calibrates, and freezes reusable, project-agnostic CodeQL rule packs (`Q*`), and then adapts them to unseen target repositories at scan time via zero-LLM project-specific contract overlay discovery.

---

## Architecture Overview

RootQL separates offline query synthesis from zero-LLM cross-project scanning across a five-stage pipeline:

```text
  Historical Bug-Fix Seed (before / after)
                    │
                    ▼
   ┌────────────────────────────────────────────────────────────┐
   │  Stage A: Seed Formalization & Dynamic Witness Oracle      │
   │  Reproduce sanitizer fault on pre-fix and clean post-fix   │
   └────────────────────────────┬───────────────────────────────┘
                                ▼
   ┌────────────────────────────────────────────────────────────┐
   │  Stage B: Witness-Calibrated Hypothesis & AST-Gated        │
   │  Mutation (W+ / W- Calibration Bundle via Clang-18 AST)    │
   └────────────────────────────┬───────────────────────────────┘
                                ▼
   ┌────────────────────────────────────────────────────────────┐
   │  Stage C: Contract-Aware CodeQL Synthesis & Freezing       │
   │  Generate Q0 -> Q* with W+/W- & contract-hook probe gates  │
   └────────────────────────────┬───────────────────────────────┘
                                ▼
             Frozen Reusable Rule Packs (frozen_packs/)
                                │
                                ▼  (Zero LLM calls)
   ┌────────────────────────────────────────────────────────────┐
   │  Stage D: Cross-Project Contract Overlay Discovery & Scan  │
   │  Auto-bind project wrappers (allocators, views, guards)    │
   │  and emit JSON + SARIF 2.1.0 reports                       │
   └────────────────────────────┬───────────────────────────────┘
                                ▼  (Optional)
   ┌────────────────────────────────────────────────────────────┐
   │  Stage E: Hybrid Triage & Dynamic Sanitizer Verification   │
   └────────────────────────────────────────────────────────────┘
```

### Key Design Principles

- **Witness-Calibrated Query Synthesis (Stages A–C)**: Rather than prompting an LLM for a one-shot query, RootQL builds a dynamically verified positive/negative witness suite (`W+` / `W-`) guarded by narrow, family-specific Clang-18 AST validators (`varyroot_v2/stage_b/proofs/`). Synthesized CodeQL rules must satisfy both precision/recall on `W+`/`W-` and explicit contract-hook increment probes before freezing.
- **Zero-LLM Cross-Project Overlay Adaptation (Stage D)**: Frozen packs expose typed contract predicates (`*_contract.qll`) instead of hardcoding library-specific API names. At scan time, Stage D automatically discovers target-project wrappers (e.g., custom allocators, nullable returns, string-view constructors) via static CodeQL discovery and binds them via an ephemeral overlay — requiring **0 LLM calls** per scanned project.
- **Modular Family Extensibility**: Adding a new C11 or C++17 family requires registering its family descriptor, narrow AST proof validator, and seed fixtures without modifying the shared core pipeline (`4,747 / 8,944` LOC, `53.1%` family-independent core).

---

## Supported Bug Families & Frozen Rule Packs

RootQL currently ships with **11 bug families** (**7 C11** + **4 C++17**). The repository includes:

- `frozen_packs/`: **11 real-seed frozen rule packs** synthesized from real open-source bug-fix commits (`SHA256SUMS` integrity verified).
- `packs/`: **11 built-in synthetic `seed01` packs** used by the default CLI and offline test suite.

| Language | Family | Description | Real-World Seed | Frozen Pack (`frozen_packs/`) |
|---|---|---|---|---|
| C11 | `npd` | Null pointer dereference | `cJSON` | `generic-npd-npd_real01_cjson` |
| C11 | `uaf_df` | Use-after-free / double free | `libjpeg-turbo` | `generic-uafdf-uaf_df_real01_libjpeg_turbo` |
| C11 | `oob` | Out-of-bounds memory access | `libtomcrypt` | `generic-oob-oob_real01_libtomcrypt` |
| C11 | `alloc_ovf` | Allocation size / integer overflow | `libyaml` | `generic-allocovf-alloc_ovf_real01_libyaml` |
| C11 | `dbz` | Division / modulo by zero | `libtiff` | `generic-dbz-dbz_real01_libtiff` |
| C11 | `fmtstr` | Uncontrolled format string | `FFmpeg` | `generic-fmtstr-fmtstr_real01_ffmpeg` |
| C11 | `uninit_ptr` | Uninitialized pointer dereference | `augeas` | `generic-uninitptr-uninit_ptr_real01_augeas` |
| C++17 | `cpp_dangling_view` | Dangling `std::string_view` / view | `iRODS` | `generic-cppdview-cpp_dangling_view_real01_irods` |
| C++17 | `cpp_ptr_uaf` | Smart-pointer raw-handle UAF | `xrdcl-pelican` | `generic-cppptruaf-cpp_ptr_uaf_real01_xrdcl_pelican` |
| C++17 | `cpp_uam` | Use-after-`std::move` | `MEGAcmd` | `generic-cppuam-cpp_uam_real01_megacmd` |
| C++17 | `cpp_vec_invalid` | `std::vector` iterator/ref invalidation | `DuckDB` | `generic-cppvecinv-cpp_vec_invalid_real01_duckdb` |

---

## Benchmark Highlights

### 1. Locked 72-Case C11 / C++17 Microbenchmark

Evaluated on the 72 locked test cases in `tests/fixtures/` (`40` C11 + `32` C++17), comparing synthesized `Q*` against unverified `Q0` and off-the-shelf static analyzers (`CodeQL CLI 2.27.2` with `codeql/cpp-queries@1.9.1`, `Clang 18.1.3`, `GCC 13.3.0`, `Cppcheck 2.13.0`). Cells report **Family-Macro F1 / Pooled F1**:

| Analyzer / Configuration | C11 (40 cases) | C++17 (32 cases) | Overall (72 cases) | Overall TP/FP/FN/TN |
|---|---:|---:|---:|---:|
| **RootQL `Q*`** | **0.932 / 0.927** | **0.929 / 0.933** | **0.931 / 0.930** | **33 / 2 / 3 / 34** |
| RootQL `Q0` (initial query) | 0.676 / 0.750 | 0.167 / 0.190 | 0.490 / 0.557 | 17 / 8 / 19 / 28 |
| Clang-18 Static Analyzer | 0.357 / 0.519 | 0.600 / 0.720 | 0.445 / 0.615 | 16 / 0 / 20 / 36 |
| Cppcheck 2.13 (`warning`/`error`) | 0.424 / 0.519 | 0.333 / 0.435 | 0.391 / 0.480 | 12 / 2 / 24 / 34 |
| GCC-13 `-fanalyzer -Wall` | 0.551 / 0.688 | 0.000 / 0.000 | 0.351 / 0.458 | 11 / 1 / 25 / 35 |
| GCC-13 `-fanalyzer` | 0.429 / 0.571 | 0.000 / 0.000 | 0.273 / 0.364 | 8 / 0 / 28 / 36 |
| CodeQL `security-extended` | 0.237 / 0.385 | 0.100 / 0.118 | 0.187 / 0.279 | 6 / 1 / 30 / 35 |
| CodeQL `code-scanning` | 0.114 / 0.182 | 0.100 / 0.118 | 0.109 / 0.154 | 3 / 0 / 33 / 36 |

### 2. NIST Juliet C v1.3 Benchmark Slice

Evaluated across **12 CWEs**, **387 base templates**, **6,966 file pairs**, and **22,776 leaf-function instances** (`Flow 01–18`, plus deduplicated `Flow 01` with `897` leaf instances; zero compile or tool failures):

| Analyzer / Configuration | Flow 01–18 Macro F1 | Flow 01–18 Pooled F1 | Flow 01 Macro F1 | Flow 01 Pooled F1 |
|---|---:|---:|---:|---:|
| **RootQL `Q*`** | **0.533** | 0.382 | **0.591** | 0.430 |
| Clang-18 Static Analyzer | 0.501 | 0.346 | 0.551 | 0.283 |
| GCC-13 `-fanalyzer -Wall` | 0.448 | 0.458 | 0.544 | 0.536 |
| CodeQL `security-extended` | 0.436 | **0.470** | 0.512 | **0.541** |
| Cppcheck 2.13 (`warning`/`error`) | 0.408 | 0.426 | 0.451 | 0.440 |
| GCC-13 `-fanalyzer` | 0.397 | 0.438 | 0.468 | 0.479 |
| RootQL `Q0` | 0.383 | 0.237 | 0.471 | 0.270 |
| CodeQL `code-scanning` | 0.264 | 0.321 | 0.331 | 0.367 |

### 3. Synthesis Ablation Progression (7 C11 Families)

Across 21 frozen ablation rule packs (`budget_matched`, `no_hypcal`, `no_wneg`), external Juliet Family-Macro F1 improves monotonically as each calibration and gating mechanism is added:

| Mode | C11 Microbenchmark (Macro / Pooled) | Juliet Flow 01–18 (Macro / Pooled) | Juliet Flow 01 (Macro / Pooled) |
|---|---:|---:|---:|
| `Q0` | 0.676 / 0.750 | 0.383 / 0.237 | 0.471 / 0.270 |
| `budget_matched` | 0.744 / 0.800 | 0.405 / 0.195 | 0.487 / 0.217 |
| `no_hypcal` | 0.939 / 0.930 | 0.435 / 0.369 | 0.505 / 0.419 |
| `no_wneg` | 0.869 / 0.870 | 0.477 / 0.377 | 0.536 / 0.421 |
| **`Q*` (Full RootQL)** | **0.932 / 0.927** | **0.533 / 0.382** | **0.591 / 0.430** |

### 4. Cross-Project Contract Overlay Impact

On 16 real-world open-source C11 and C++17 repositories (`7` C11: `c-ares`, `ctags`, `libarchive`, `nng`, `paho-mqtt-c`, `parted`, `recutils`; `9` C++17: `abseil-cpp`, `flatbuffers`, `jsoncpp`, `leveldb`, `re2`, `rocksdb`, `spdlog`, `xgboost`, `yaml-cpp`), enabling Stage D contract overlays expands static alert coverage purely through project-specific wrapper discovery (`0` OFF-only regressions):

- **7 C11 repositories**: `4,237` (Overlay OFF) → `5,162` (Overlay ON) findings (`+925` ON-only; `918` via contract slots)
- **9 C++17 repositories**: `12` (Overlay OFF) → `356` (Overlay ON) findings (`+344` ON-only via `contract_view_ctor`)

---

## Prerequisites

- **OS**: Linux (tested on Ubuntu 22.04 / 24.04 x86_64)
- **Python**: `>= 3.11` (zero third-party pip runtime dependencies; `pytest` only for tests; Stage D scanning also runs on Python 3.10+)
- **CodeQL CLI**: `2.27.2` (with C/C++ standard library packs under `$ROOTQL_CODEQL_DIR/packages`)
- **Docker**: Required for isolated CodeQL query execution (`Stage C`/`D`) and sandboxed sanitizer witness execution (`Stage A`/`B`/`E`)
- **Compiler & LLVM Toolchain** *(required for Stages A, B, E and source-tree builds)*: `clang-18`, `clang++-18`, `llvm-18` (`llvm-symbolizer-18`, `llvm-profdata-18`, `llvm-cov-18`), and `binutils` (`c++filt`)

Install host toolchain packages on Ubuntu 24.04:

```bash
sudo apt-get update && sudo apt-get install -y clang-18 llvm-18 binutils docker.io
```

Build the minimal offline sandbox image from the included `Dockerfile`:

```bash
docker build -t rootql-sandbox:latest .
```

Configure the CodeQL toolchain location (and optional custom sandbox image name) via environment variables:

```bash
export ROOTQL_CODEQL_DIR=/path/to/codeql-2.27.2
export ROOTQL_SANDBOX_IMAGE=rootql-sandbox:latest
# Backward-compatible aliases also supported:
# export VARYROOT_CODEQL_DIR=/path/to/codeql-2.27.2
# export VARYROOT_SANDBOX_IMAGE=rootql-sandbox:latest
```

Install the package in editable mode (or run directly via `python3 -m varyroot_v2`):

```bash
pip install -e .
```

Verify environment configuration:

```bash
python3 -m varyroot_v2 m0-check
```

---

## Quick Start

### 1. Zero-LLM Offline Scanning (Stage D)

Scan an existing CodeQL database or C/C++ source tree using the **11 real-seed frozen packs** in `frozen_packs/` (no LLM API key required):

```bash
# Scan an existing C11 CodeQL database with real-seed frozen packs
python3 -m varyroot_v2 scan \
  --db /path/to/codeql-db \
  --packs-dir frozen_packs \
  --out runs/my-db-scan

# Scan a C source tree directly (copied into tmp/ before building)
python3 -m varyroot_v2 scan \
  --source-root /path/to/c-project \
  --packs-dir frozen_packs \
  --out runs/my-source-scan

# Scan with a custom build command and C++17 mode
python3 -m varyroot_v2 scan \
  --source-root /path/to/cpp-project \
  --language cpp --std c++17 \
  --build-cmd "cmake -B build && cmake --build build -j4" \
  --packs-dir frozen_packs \
  --out runs/my-cpp-scan
```

Each scan emits:
- `stage_d_report.json` — per-pack execution status, overlay discovery counts, and timing
- `findings.json` — deduplicated structured findings with source/sink locations and contract slots
- `findings.sarif` — SARIF 2.1.0 report compatible with IDE / CI viewers
- `summary.md` — human-readable scan summary

To run an overlay OFF ablation for comparison, pass `--no-overlay`.

### 2. End-to-End Rule Synthesis from a Bug-Fix Seed (Stages A → B → C → D)

Provide a private API key file (`--key-path`) and a seed directory (see `seeds/` for examples):

```bash
python3 -m varyroot_v2 run \
  --seed seeds/uninit_ptr_seed01 \
  --out runs/my-synth-run \
  --key-path /path/to/private_api.key \
  --max-usd 1.80 \
  --db /path/to/target-codeql-db
```

### 3. Stage-by-Stage Execution & Verification

Individual pipeline stages can be invoked independently for inspection or debugging:

```bash
python3 -m varyroot_v2 fetch-seed --help
python3 -m varyroot_v2 stage-a --help
python3 -m varyroot_v2 stage-b --help
python3 -m varyroot_v2 stage-c --help
python3 -m varyroot_v2 stage-d --help
python3 -m varyroot_v2 verify --help
```

### 4. Running the Offline Test Suite

```bash
python3 -m pytest -q
```

Verify SHA-256 integrity of all frozen packs:

```bash
for d in frozen_packs/*/; do
  (cd "$d" && sha256sum -c SHA256SUMS)
done
```

---

## Repository Layout

```text
RootQL/
├── frozen_packs/          # 11 real-seed frozen CodeQL rule packs (7 C11 + 4 C++17, SHA256SUMS verified)
├── packs/                 # 11 built-in synthetic seed01 rule packs for default CLI & tests
├── seeds/                 # 11 synthetic seed fixtures (before/after patches + metadata)
├── tests/                 # Offline unit tests & 72-case locked C11/C++17 microbenchmark fixtures
├── varyroot_v2/           # Core Python package implementing RootQL
│   ├── core/              # Config, CodeQL runner, Clang/sanitizer sandbox, LLM ledger, family registry
│   ├── stage_a/           # Seed extraction, formalization, and dynamic witness verification
│   ├── stage_b/           # Witness calibration, mutation loop, and Clang-18 AST proof validators (proofs/)
│   ├── stage_c/           # Contract-aware CodeQL synthesis, scaffold, and pack freezing gates
│   ├── stage_d/           # Zero-LLM project contract overlay discovery and multi-pack scanner
│   ├── stage_e/           # Optional hybrid LLM triage and dynamic sanitizer verification
│   ├── pipeline.py        # Unified run / scan orchestration
│   ├── report.py          # JSON / SARIF 2.1.0 / Markdown reporting
│   └── __main__.py        # CLI entry point
├── Dockerfile             # Minimal Ubuntu 24.04 runtime image for offline sandboxed execution
├── pyproject.toml         # Package & pytest configuration
└── README.md
```

---

## Security & Responsible Use

RootQL is designed strictly for **defensive software engineering, static bug detection, and code auditing**.

- Never commit API keys, credentials, or private tokens into this repository (`.gitignore` excludes `*.key`, `.env`, `runs/`, and `tmp/`).
- Do not query production CodeQL databases in place; Stage D isolates temporary work copies under `tmp/`.
