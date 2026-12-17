"""Automated independence and hidden-category audit for patch-driven modules."""
import ast
import re
import subprocess
import sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]


def _route2_modules():
    return ('varyroot_v2.core.config','varyroot_v2.core.languages','varyroot_v2.core.roles',
            'varyroot_v2.core.evidence','varyroot_v2.core.pack_verify','varyroot_v2.core.schemas',
            'varyroot_v2.stage_a.patch_driven','varyroot_v2.stage_b.blind_eval',
            'varyroot_v2.stage_b.verifier','varyroot_v2.stage_b.patch_driven',
            'varyroot_v2.stage_c.clean_background','varyroot_v2.stage_c.patch_driven',
            'varyroot_v2.stage_d.pack_loader','varyroot_v2.stage_d.contract_overlay',
            'varyroot_v2.stage_d.runner','varyroot_v2.stage_d.paired_eval',
            'varyroot_v2.stage_d.pipeline','varyroot_v2.stage_e.patch_driven',
            'varyroot_v2.report','varyroot_v2.route2_pipeline')


def test_audit_all_route2_modules_zero_direct_or_transitive_families_or_proofs_import():
    code='import importlib,sys; mods='+repr(_route2_modules())+'; [importlib.import_module(m) for m in mods]; assert "varyroot_v2.core.families" not in sys.modules; assert not any(m.startswith("varyroot_v2.stage_b.proofs") for m in sys.modules)'
    result=subprocess.run([sys.executable,'-c',code],cwd=ROOT,text=True,capture_output=True)
    assert result.returncode==0,result.stderr


def test_audit_zero_cross_stage_or_v1_imports_across_entire_repo():
    import varyroot_v2.route2_pipeline
    stage_root=ROOT/'varyroot_v2'
    for directory in stage_root.glob('stage_*'):
        for path in directory.rglob('*.py'):
            tree=ast.parse(path.read_text())
            for node in ast.walk(tree):
                if isinstance(node,ast.Import):
                    names=[alias.name for alias in node.names]
                elif isinstance(node,ast.ImportFrom):
                    names=[('.'*node.level)+(node.module or '')]
                else: continue
                for name in names:
                    assert name!='varyroot' and not name.startswith('varyroot.')
                    if name.startswith('varyroot_v2.stage_'):
                        assert name.split('.')[1]==directory.name,(path,node.lineno,name)
                    if name.startswith('..stage_'):
                        assert name.split('.')[2]==directory.name,(path,node.lineno,name)


def test_audit_route2_code_and_prompts_have_zero_hidden_family_rules():
    import varyroot_v2.route2_pipeline
    pattern=re.compile(r'(?<![A-Za-z0-9_])(?:uaf_df|uninit_ptr|alloc_ovf|cpp_uam|cpp_ptr_uaf|cpp_dangling_view|cpp_vec_invalid|fmtstr|dbz|oob|npd|pos_axis_catalog|neg_axis_catalog|FamilyProfile|witness_prompt_guidance)(?![A-Za-z0-9_])',re.I)
    for module in _route2_modules():
        path=ROOT.joinpath(*module.split('.')).with_suffix('.py')
        tree=ast.parse(path.read_text())
        for node in ast.walk(tree):
            if isinstance(node,(ast.Name,ast.Attribute,ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef,ast.arg,ast.alias)):
                value=(node.id if isinstance(node,ast.Name) else node.attr if isinstance(node,ast.Attribute) else
                       node.arg if isinstance(node,ast.arg) else node.name)
                assert not pattern.search(value),(path,node.lineno)
            if isinstance(node,ast.Constant) and isinstance(node.value,str):
                assert not pattern.search(node.value),(path,node.lineno)


def test_audit_zero_hardcoded_runs_paths_in_production_code():
    import varyroot_v2.route2_pipeline
    for path in (ROOT/'varyroot_v2').rglob('*.py'):
        tree=ast.parse(path.read_text())
        for node in ast.walk(tree):
            if isinstance(node,ast.Constant) and isinstance(node.value,str):
                assert 'runs/' not in node.value and ('runs'+chr(92)) not in node.value,(path,node.lineno)
