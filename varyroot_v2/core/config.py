"""Paths and tool choices for the isolated v2 workspace."""
import os
import shutil
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
CODEQL_DIR = Path(os.environ.get('ROOTQL_CODEQL_DIR') or os.environ.get('VARYROOT_CODEQL_DIR') or '/home/tq/varyroot/toolchains/codeql-2.27.2')
SANDBOX_IMAGE = os.environ.get('VARYROOT_SANDBOX_IMAGE', 'varyroot-agent-a:step07')
CLANG = Path('/usr/bin/clang-18')
CLANGXX = Path('/usr/bin/clang++-18')
SYMBOLIZER = Path('/usr/bin/llvm-symbolizer-18')
PROFDATA = Path('/usr/bin/llvm-profdata-18')
COV = Path('/usr/bin/llvm-cov-18')
PACKS_DIR = PROJECT_ROOT / 'packs'
TMP_ROOT = PROJECT_ROOT / 'tmp'


def _tool_bin(env_name, fallback):
    override = os.environ.get(env_name)
    if override:
        path = Path(override)
        return path if path.is_file() and os.access(path, os.X_OK) else None
    found = shutil.which(fallback)
    return Path(found) if found else None


def get_cbmc_bin():
    return _tool_bin('ROOTQL_CBMC_BIN', 'cbmc')


def get_esbmc_bin():
    return _tool_bin('ROOTQL_ESBMC_BIN', 'esbmc')


def get_cbmc_ld_library_path():
    return os.environ.get('ROOTQL_CBMC_LD_LIBRARY_PATH', '')
