"""Offline upstream seed extraction with real files and local Git history."""
import hashlib
import json
import subprocess
import sys
from pathlib import Path
import pytest
from varyroot_v2.stage_a.fetch_seed import extract_function, fetch_seed
from varyroot_v2.stage_a.intake import InputLeakError, load_seed


def test_local_files_comments_and_cli(tmp_path):
    before = tmp_path/'before.c'; after = tmp_path/'after.c'; out = tmp_path/'seed'
    before.write_text('/* CVE-2024-9999 */\nint target(int x) { return 10 / x; }\n')
    after.write_text('/* CVE-2024-9999 */\nint target(int x) { return 10 / (x ? x : 1); }\n')
    result=fetch_seed(before_file=before,after_file=after,target_function='target',
                      family='dbz',out=out,provenance_out=tmp_path/'provenance.json')
    seed=load_seed(out)
    assert result['status']=='fetched' and result['comments_stripped']
    assert 'CVE-' not in seed['before'] and '10 / x' in seed['before']
    assert seed['after'].endswith('}\n')
    assert {p.name for p in out.iterdir()}=={'before_fn.c','after_fn.c','patch.diff','seed.json'}
    provenance=json.loads((tmp_path/'provenance.json').read_text())
    assert provenance['source_mode']=='local_files'
    assert provenance['raw_before_sha256']==hashlib.sha256(before.read_bytes()).hexdigest()
    assert provenance['seed_source_sha256']==seed['source_sha256']
    cli=subprocess.run([sys.executable,'-m','varyroot_v2','fetch-seed','--before-file',str(before),
        '--after-file',str(after),'--target-function','target','--family','dbz','--out',str(tmp_path/'cli')],
        text=True,capture_output=True,check=True)
    assert json.loads(cli.stdout)['status']=='fetched'


def test_local_git_ctor_dtor_initializers(tmp_path):
    repo=tmp_path/'repo';repo.mkdir()
    def git(*args):
        return subprocess.run(['git','-C',str(repo),*args],text=True,capture_output=True,check=True).stdout.strip()
    git('init');git('config','user.email','test@example.org');git('config','user.name','Test')
    src=repo/'box.cpp'
    head='struct Box { int v; Box(int); ~Box(); };\n'
    src.write_text(head+'Box::Box(int x) : v{x} { v += 1; }\nBox::~Box() { v = 1; }\n')
    git('add','box.cpp');git('commit','-m','pre');pre=git('rev-parse','HEAD')
    src.write_text(head+'Box::Box(int x) : v{x} { v += 2; }\nBox::~Box() { v = 0; }\n')
    git('commit','-am','fix');fix=git('rev-parse','HEAD')
    ctor=fetch_seed(git_dir=repo,fix_commit=fix,file='box.cpp',target_function='Box::Box',
                    family='cpp_vec_invalid',out=tmp_path/'ctor',provenance_out=tmp_path/'ctor.json')
    dtor=fetch_seed(git_dir=repo,fix_commit=fix,pre_commit=pre,file='box.cpp',target_function='Box::~Box',
                    family='cpp_vec_invalid',out=tmp_path/'dtor')
    assert ctor['target_function']=='Box' and dtor['target_function']=='~Box'
    assert ': v{x} { v += 2; }' in load_seed(tmp_path/'ctor')['after']
    assert 'Box::~Box() { v = 0; }' in load_seed(tmp_path/'dtor')['after']
    assert json.loads((tmp_path/'ctor.json').read_text())['pre_commit']==pre


def test_fail_closed(tmp_path):
    before=tmp_path/'before.c';after=tmp_path/'after.c'
    before.write_text('int target(void) { return 1; }\n')
    after.write_text('int target(void) { return 2; }\n')
    with pytest.raises(ValueError,match='provenance_must_be_outside'):
        fetch_seed(before_file=before,after_file=after,target_function='target',family='dbz',
                   out=tmp_path/'out',provenance_out=tmp_path/'out/provenance.json')
    with pytest.raises(ValueError,match='unchanged'):
        fetch_seed(before_file=before,after_file=before,target_function='target',family='dbz',out=tmp_path/'same')
    with pytest.raises(ValueError,match='not_unique'):
        extract_function(before.read_text(),'missing')
    with pytest.raises(ValueError,match='not_unique'):
        extract_function('int f(int x){return x;}\nint f(char x){return x;}\n','f')
    before.write_text('const char *target(void) { return "https://example.com"; }\n')
    after.write_text('const char *target(void) { return "https://example.org"; }\n')
    with pytest.raises(InputLeakError):
        fetch_seed(before_file=before,after_file=after,target_function='target',family='dbz',out=tmp_path/'leak')


def test_github_transport_and_member_function(tmp_path, monkeypatch):
    import io
    import importlib
    module=importlib.import_module('varyroot_v2.stage_a.fetch_seed')
    pre='a'*40; fix='b'*40
    before='struct Box { int v; int get() const; };\nint Box::get() const { return v; }\n'
    after='struct Box { int v; int get() const; };\nint Box::get() const { return v + 1; }\n'
    class Response(io.BytesIO):
        def __enter__(self): return self
        def __exit__(self,*args): self.close()
    def urlopen(request,timeout):
        assert timeout==30 and request.get_header('User-agent')=='VaryRoot-v2'
        url=request.full_url
        if url.endswith('/commits/'+fix):
            return Response(json.dumps({'parents':[{'sha':pre}],
                'files':[{'filename':'src/box.cpp'}]}).encode())
        if '/'+pre+'/' in url:return Response(before.encode())
        if '/'+fix+'/' in url:return Response(after.encode())
        raise AssertionError(url)
    monkeypatch.setattr(module,'urlopen',urlopen)
    result=fetch_seed(repo='owner/name',fix_commit=fix,target_function='Box::get',
        family='cpp_vec_invalid',out=tmp_path/'github',provenance_out=tmp_path/'github.json')
    assert result['target_function']=='get'
    assert 'int Box::get() const { return v + 1; }' in load_seed(tmp_path/'github')['after']
    assert json.loads((tmp_path/'github.json').read_text())['source_mode']=='github'


def test_comment_strip_preserves_code_string(tmp_path):
    before=tmp_path/'before.c'; after=tmp_path/'after.c'
    before.write_text('int target(void) { /* CVE-2024-9999 */ const char *s="a//b"; return s[0]; }\n')
    after.write_text('int target(void) { /* CVE-2024-9999 */ const char *s="a//b"; return s[1]; }\n')
    fetch_seed(before_file=before,after_file=after,target_function='target',family='dbz',out=tmp_path/'seed')
    assert '"a//b"' in load_seed(tmp_path/'seed')['after']


def test_namespace_member_first_and_later_definition():
    source = '''#include <utility>
namespace duckdb {
int LoopCommand::ExecuteInternal() { return 1; }
int Other::run() { return 2; }
}
'''
    assert extract_function(source, 'LoopCommand::ExecuteInternal') == 'int LoopCommand::ExecuteInternal() { return 1; }\n'
    assert extract_function(source, 'Other::run') == 'int Other::run() { return 2; }\n'


def test_extern_c_under_preprocessor():
    source = '''#ifdef __cplusplus
extern "C" {
#endif
int target(void) { return 1; }
#ifdef __cplusplus
}
#endif
'''
    assert extract_function(source, 'target') == 'int target(void) { return 1; }\n'


@pytest.mark.parametrize('return_type', ['const char*', 'std::pair<int, int>'])
def test_trailing_return_skips_declaration(return_type):
    source = f'''auto Foo::bar() const -> {return_type};
auto Foo::bar() const -> {return_type} {{ return value; }}
'''
    assert extract_function(source, 'Foo::bar') == f'auto Foo::bar() const -> {return_type} {{ return value; }}\n'


def test_preprocessor_alternative_braces_before_target():
    source = '''void prior(int x) {
#if FLAG
 if (x) {
#else
 if (!x) {
#endif
  x++;
 }
}
int target(void) { return 1; }
'''
    assert extract_function(source, 'target') == 'int target(void) { return 1; }\n'
