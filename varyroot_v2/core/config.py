"""Paths and tool choices for the isolated v2 workspace."""
import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
CODEQL_DIR = Path(os.environ.get("ROOTQL_CODEQL_DIR") or os.environ.get("VARYROOT_CODEQL_DIR", "/opt/codeql"))
SANDBOX_IMAGE = os.environ.get("ROOTQL_SANDBOX_IMAGE") or os.environ.get("VARYROOT_SANDBOX_IMAGE", "rootql-sandbox:latest")
CLANG = Path("/usr/bin/clang-18")
CLANGXX = Path("/usr/bin/clang++-18")
SYMBOLIZER = Path("/usr/bin/llvm-symbolizer-18")
PROFDATA = Path("/usr/bin/llvm-profdata-18")
COV = Path("/usr/bin/llvm-cov-18")
PACKS_DIR = PROJECT_ROOT / "packs"
TMP_ROOT = PROJECT_ROOT / "tmp"
