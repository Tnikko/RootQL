import stat
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

from varyroot_v2.core import codeql


EIGHT_COLUMNS = ("path", "sl", "sc", "el", "ec", "kind", "source_call", "slot")


@pytest.fixture
def scratch():
    codeql.TMP_ROOT.mkdir(exist_ok=True)
    with TemporaryDirectory(dir=codeql.TMP_ROOT) as directory:
        yield Path(directory)


def test_decode_csv_accepts_explicit_eight_columns():
    header = ",".join(EIGHT_COLUMNS)
    rows = codeql.decode_csv(header + "\na.c,1,2,3,4,call,source,0\n",
                              expected_columns=EIGHT_COLUMNS)
    assert rows == [dict(zip(EIGHT_COLUMNS, ("a.c", "1", "2", "3", "4", "call", "source", "0")))]


def test_decode_csv_rejects_wrong_headers_with_specific_error():
    with pytest.raises(ValueError, match="^expected_14_column_csv$"):
        codeql.decode_csv("wrong,header\n")
    with pytest.raises(ValueError, match="^unexpected_csv_header$"):
        codeql.decode_csv("wrong,header\n", expected_columns=EIGHT_COLUMNS)


def _inputs(scratch):
    master = scratch / "master"
    master.mkdir()
    (master / "codeql-database.yml").write_text("name: test\n")
    nested = master / "nested"
    nested.mkdir()
    (nested / "data").write_text("read only")
    for path in (master / "codeql-database.yml", nested / "data"):
        path.chmod(0o400)
    nested.chmod(0o500)
    master.chmod(0o500)
    query = scratch / "query.ql"
    query.write_text("select 1")
    cache = scratch / "cache"
    cache.mkdir()
    return master, query, cache


def test_run_query_uses_writable_private_copy_and_eight_column_csv(scratch, monkeypatch):
    master, query, cache = _inputs(scratch)
    monkeypatch.setattr(codeql, "TMP_ROOT", scratch)
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        if cmd[0] == "docker":
            copy = next(Path(arg.split(":/db:rw")[0]) for arg in cmd if arg.endswith(":/db:rw"))
            assert copy != master
            assert (copy / "nested" / "data").stat().st_mode & stat.S_IWUSR
            assert (copy / "nested").stat().st_mode & stat.S_IRWXU == stat.S_IRWXU
            assert (copy / "codeql-database.yml").stat().st_mode & stat.S_IWUSR
            (copy.parent / "query.log").write_text("Found in cache")
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return subprocess.CompletedProcess(cmd, 0, ",".join(EIGHT_COLUMNS) +
                                           "\na.c,1,2,3,4,call,source,0\n", "")

    monkeypatch.setattr(codeql.subprocess, "run", fake_run)
    receipt, rows = codeql.run_query(master, query, cache=cache,
                                     expected_columns=EIGHT_COLUMNS)
    assert receipt["exit_code"] == 0
    assert rows[0]["slot"] == "0"
    assert len(calls) == 2
    assert not (master / "nested" / "data").stat().st_mode & stat.S_IWUSR
    assert not (master / "nested").stat().st_mode & stat.S_IWUSR
    assert not list(scratch.glob("tmp*"))


def test_run_query_cleans_partial_readonly_copy_after_copy_failure(scratch, monkeypatch):
    master, query, cache = _inputs(scratch)
    monkeypatch.setattr(codeql, "TMP_ROOT", scratch)
    original_copytree = codeql.shutil.copytree
    cleaned = []
    original_cleanup = codeql.rmtree_readonly

    def partial_copy(src, dst, *args, **kwargs):
        result = original_copytree(src, dst, *args, **kwargs)
        if Path(dst).name == "db":
            raise RuntimeError("copy interrupted")
        return result

    def track_cleanup(path):
        cleaned.append(Path(path))
        original_cleanup(path)

    monkeypatch.setattr(codeql.shutil, "copytree", partial_copy)
    monkeypatch.setattr(codeql, "rmtree_readonly", track_cleanup)
    with pytest.raises(RuntimeError, match="copy interrupted"):
        codeql.run_query(master, query, cache=cache)
    assert len(cleaned) == 1
    assert not cleaned[0].exists()
    assert not list(scratch.glob("tmp*"))



def test_run_query_skips_only_unreadable_auxiliary_log(scratch,monkeypatch):
    master,query,cache=_inputs(scratch)
    master.chmod(0o700)
    log_dir=master/"log"
    log_dir.mkdir()
    trace=log_dir/"build-tracer.log"
    trace.write_text("auxiliary log")
    trace.chmod(0)
    master.chmod(0o500)
    monkeypatch.setattr(codeql,"TMP_ROOT",scratch)
    def fake_run(cmd,**kwargs):
        if cmd[0]=="docker":
            copy=next(Path(arg.split(":/db:rw")[0]) for arg in cmd if arg.endswith(":/db:rw"))
            assert (copy/"codeql-database.yml").is_file()
            assert not (copy/"log"/"build-tracer.log").exists()
            (copy.parent/"query.log").write_text("Found in cache")
            return subprocess.CompletedProcess(cmd,0,"","")
        return subprocess.CompletedProcess(cmd,0,",".join(codeql.CSV_COLUMNS)+"\n","")
    monkeypatch.setattr(codeql.subprocess,"run",fake_run)
    receipt,rows=codeql.run_query(master,query,cache=cache)
    assert receipt["exit_code"]==0 and rows==[]
    assert not trace.stat().st_mode & stat.S_IRUSR
    assert not list(scratch.glob("tmp*"))
