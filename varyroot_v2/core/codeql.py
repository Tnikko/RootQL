"""Read-only-pack CodeQL cells on separate physical database copies."""
import csv
import hashlib
import io
import os
import shlex
import shutil
import stat
import subprocess
import time
from pathlib import Path
from tempfile import TemporaryDirectory
from .config import CODEQL_DIR, SANDBOX_IMAGE, TMP_ROOT

CSV_COLUMNS = ("path","sl","sc","el","ec","kind","source_call","slot","multiplicity","function","source_sl","source_sc","source_el","source_ec")

def decode_csv(text, expected_columns=CSV_COLUMNS, *, allow_legacy_10col=False):
    reader = csv.DictReader(io.StringIO(text))
    if (allow_legacy_10col and tuple(expected_columns) == CSV_COLUMNS
        and reader.fieldnames is not None and tuple(reader.fieldnames) == CSV_COLUMNS[:10]):
        return [{**row, **{name: "" for name in CSV_COLUMNS[10:]}} for row in reader]
    if reader.fieldnames is None or tuple(reader.fieldnames) != tuple(expected_columns):
        raise ValueError("expected_14_column_csv" if tuple(expected_columns) == CSV_COLUMNS else "unexpected_csv_header")
    return list(reader)

def memory_peak_bytes():
    for path in (Path("/sys/fs/cgroup/memory.peak"), Path("/sys/fs/cgroup/memory/memory.max_usage_in_bytes")):
        if path.is_file():
            try:
                return int(path.read_text().strip())
            except ValueError:
                pass
    return None

def _sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def _unreadable_aux_logs(directory, names):
    return {name for name in names if Path(directory).name=="log"
            and not os.access(Path(directory)/name,os.R_OK)}


def run_query(master_db, query, *, cache, timeout=900, log_path=None, expected_columns=CSV_COLUMNS, allow_legacy_10col=False):
    master = Path(master_db).resolve(strict=True)
    query = Path(query).resolve(strict=True)
    cache = Path(cache).resolve(strict=True)
    meta = master/"codeql-database.yml"
    if not meta.is_file() or master.is_symlink() or not cache.is_dir():
        raise ValueError("invalid_codeql_cell_input")
    for path in master.rglob("*"):
        if path.is_symlink() or path.name == "api.txt":
            raise ValueError("unsafe_database_tree")
    original = _sha(meta)
    TMP_ROOT.mkdir(exist_ok=True)
    with TemporaryDirectory(dir=TMP_ROOT) as directory:
        work = Path(directory)
        copy = work/"db"
        try:
            shutil.copytree(master,copy,copy_function=shutil.copy2,
                            ignore=_unreadable_aux_logs)
            for root, dirs, files in os.walk(copy):
                root = Path(root)
                root.chmod(root.stat().st_mode | stat.S_IRWXU)
                for name in dirs:
                    child = root/name
                    child.chmod(child.stat().st_mode | stat.S_IRWXU)
                for name in files:
                    child = root/name
                    child.chmod(child.stat().st_mode | stat.S_IWUSR)
            if _sha(copy/"codeql-database.yml") != original or os.stat(meta).st_ino == os.stat(copy/"codeql-database.yml").st_ino:
                raise RuntimeError("database_copy_not_independent")
            cpu_limit = int(os.environ["VARYROOT_CODEQL_CPUS"]) if os.environ.get("VARYROOT_CODEQL_CPUS") else min(5, os.cpu_count() or 4)
            mem_limit = os.environ.get("VARYROOT_CODEQL_MEMORY") or "5g"
            ram_mb = int(os.environ["VARYROOT_CODEQL_RAM"]) if os.environ.get("VARYROOT_CODEQL_RAM") else 4096
            inner = ("cp -a /cache-ro /tmp/ql-cache && chmod -R u+w /tmp/ql-cache && "
                     "timeout -k 5 \"$1\" /codeql/codeql query run \"/pack/$2\" --database=/db "
                     "--output=/out/result.bqrs --additional-packs=/packages "
                     "--compilation-cache=/tmp/ql-cache --threads="+str(cpu_limit)+" --ram="+str(ram_mb)+" > /out/query.log 2>&1; "
                     "rc=$?; { cat /sys/fs/cgroup/memory.peak 2>/dev/null || "
                     "cat /sys/fs/cgroup/memory/memory.max_usage_in_bytes 2>/dev/null || true; } "
                     "> /out/memory.peak; exit \"$rc\"")
            cmd = ["docker","run","--rm","--network","none","--read-only","--cpus",str(cpu_limit),
                   "--memory",mem_limit,"--user",f"{os.getuid()}:{os.getgid()}",
                   "--tmpfs","/tmp:rw,exec,size=2g","--tmpfs","/output:rw,size=32m",
                   "-e","HOME=/tmp","-e","CODEQL_ALLOW_INSTALLATION_ANYWHERE=true",
                   "-v",f"{(CODEQL_DIR / 'codeql').resolve()}:/codeql:ro",
                   "-v",f"{(CODEQL_DIR/'packages').resolve()}:/packages:ro",
                   "-v",f"{query.parent}:/pack:ro","-v",f"{cache}:/cache-ro:ro",
                   "-v",f"{copy}:/db:rw","-v",f"{work}:/out:rw",
                   SANDBOX_IMAGE,"sh","-c",inner,"codeql-cell",str(timeout),query.name]
            start = time.monotonic()
            try:
                result = subprocess.run(cmd,capture_output=True,text=True,timeout=timeout+90)
            except subprocess.TimeoutExpired:
                raise RuntimeError("codeql_cell_timeout") from None
            finally:
                log = (work/"query.log").read_text(errors="replace") if (work/"query.log").exists() else ""
                if log_path is not None:
                    Path(log_path).parent.mkdir(parents=True,exist_ok=True)
                    Path(log_path).write_text(log)
            peak = (work/"memory.peak").read_text().strip() if (work/"memory.peak").exists() else ""
            receipt = {"exit_code":result.returncode,"wall_seconds":round(time.monotonic()-start,3),
                       "found_in_cache":"Found in cache" in log,
                       "memory_peak_bytes":int(peak) if peak.isdigit() else None}
            if result.returncode or not receipt["found_in_cache"]:
                raise RuntimeError("codeql_cell_failed:"+str(receipt))
            decoded = subprocess.run([str(CODEQL_DIR/"codeql"/"codeql"),"bqrs","decode",str(work/"result.bqrs"),
                                      "--format=csv"],capture_output=True,text=True,check=True)
            rows = decode_csv(decoded.stdout, expected_columns=expected_columns,
                              allow_legacy_10col=allow_legacy_10col)
            if _sha(meta) != original:
                raise RuntimeError("original_database_metadata_changed")
            return receipt, rows
        finally:
            rmtree_readonly(copy)

def compile_pack(pack_dir, queries, cache_dir, logs_dir):
    """Precompile a read-only query pack in an offline disposable container."""
    pack = Path(pack_dir).resolve(strict=True)
    cache = Path(cache_dir).resolve()
    logs = Path(logs_dir).resolve()
    if cache.exists() and any(cache.iterdir()):
        raise ValueError("cache_must_be_new_or_empty")
    cache.mkdir(parents=True, exist_ok=True)
    logs.mkdir(parents=True, exist_ok=True)
    names = []
    for query in queries:
        path = Path(query).resolve(strict=True)
        if not path.is_relative_to(pack) or path.suffix != ".ql":
            raise ValueError("query_outside_pack")
        names.append(str(path.relative_to(pack)))
    cpu_limit = int(os.environ["VARYROOT_CODEQL_CPUS"]) if os.environ.get("VARYROOT_CODEQL_CPUS") else min(5, os.cpu_count() or 4)
    mem_limit = os.environ.get("VARYROOT_CODEQL_MEMORY") or "5g"
    ram_mb = int(os.environ["VARYROOT_CODEQL_RAM"]) if os.environ.get("VARYROOT_CODEQL_RAM") else 3072
    compile_timeout = int(os.environ["VARYROOT_CODEQL_COMPILE_TIMEOUT"]) if os.environ.get("VARYROOT_CODEQL_COMPILE_TIMEOUT") else 300
    cmd = ["docker", "run", "--rm", "--network", "none", "--read-only",
           "--cpus", str(cpu_limit), "--memory", mem_limit,
           "--user", f"{os.getuid()}:{os.getgid()}",
           "--tmpfs", "/tmp:rw,exec,size=2g", "-e", "HOME=/tmp", "-e", "TMPDIR=/tmp",
           "-e", "CODEQL_ALLOW_INSTALLATION_ANYWHERE=true",
           "-v", f"{(CODEQL_DIR / 'codeql').resolve()}:/codeql:ro",
           "-v", f"{(CODEQL_DIR / 'packages').resolve()}:/packages:ro",
           "-v", f"{pack}:/pack:ro", "-v", f"{cache}:/cache:rw",
           SANDBOX_IMAGE, "timeout", "-k", "5", str(compile_timeout), "/codeql/codeql", "query", "compile",
           "--additional-packs=/packages", "--no-default-compilation-cache",
           "--compilation-cache=/cache", "--threads="+str(cpu_limit), "--ram="+str(ram_mb),
           *("/pack/" + name for name in names)]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=compile_timeout+60)
    except subprocess.TimeoutExpired:
        (logs / "compile.log").write_text("ERROR: codeql_compile_timeout\n")
        raise RuntimeError("codeql_pack_compile_failed") from None
    log = result.stdout + result.stderr
    if result.returncode in (124, 137):
        log += "\nERROR: codeql_compile_timeout\n"
    (logs / "compile.log").write_text(log)
    if result.returncode:
        raise RuntimeError("codeql_pack_compile_failed")
    for path in sorted(cache.rglob("*"), reverse=True):
        path.chmod(path.stat().st_mode & ~0o222)
    cache.chmod(cache.stat().st_mode & ~0o222)
    return cache


def rmtree_readonly(path):
    path=Path(path)
    if not path.exists():
        return
    if path.is_symlink():
        raise ValueError("readonly_cache_symlink")
    for root,dirs,files in os.walk(path):
        root=Path(root)
        root.chmod(root.stat().st_mode | stat.S_IRWXU)
        for name in dirs:
            child=root/name
            if not child.is_symlink():
                child.chmod(child.stat().st_mode | stat.S_IRWXU)
        for name in files:
            child=root/name
            if not child.is_symlink():
                child.chmod(child.stat().st_mode | stat.S_IWUSR)
    shutil.rmtree(path)


def create_database(source_root, src_relpaths, db_dir, *, language="c", std="c11"):
    root=Path(source_root)
    if root.is_symlink() or not root.is_dir() or language not in {"c","c++"}:
        raise ValueError("invalid_database_source")
    root=root.resolve(strict=True)
    if not src_relpaths:
        raise ValueError("empty_database_source")
    sources=[]
    for rel in src_relpaths:
        rel=Path(rel)
        if rel.is_absolute() or ".." in rel.parts or not rel.parts:
            raise ValueError("unsafe_database_source")
        src=root/rel
        if any(p.is_symlink() for p in (src,*src.parents) if p==root or p.is_relative_to(root)):
            raise ValueError("unsafe_database_source")
        if not src.is_file() or not src.resolve(strict=True).is_relative_to(root):
            raise ValueError("unsafe_database_source")
        sources.append(src.resolve(strict=True))
    db=Path(db_dir).resolve()
    db.parent.mkdir(parents=True,exist_ok=True)
    TMP_ROOT.mkdir(exist_ok=True)
    with TemporaryDirectory(dir=TMP_ROOT) as directory:
        work=Path(directory)
        obj=work/"obj"
        obj.mkdir()
        build=work/"build.sh"
        compiler="/usr/bin/clang++-18" if language=="c++" else "/usr/bin/clang-18"
        build.write_text("set -e\n"+"".join(
            f"{compiler} -std={shlex.quote(std)} -c {shlex.quote(str(src))} -o {shlex.quote(str(obj / (str(i) + '.o')))}\n"
            for i,src in enumerate(sources)))
        cmd=[str(CODEQL_DIR/"codeql"/"codeql"),"database","create",str(db),
             "--language=cpp","--source-root="+str(root),
             "--command=/bin/sh "+str(build),"--overwrite"]
        env={**os.environ,"CODEQL_ALLOW_INSTALLATION_ANYWHERE":"true"}
        result=subprocess.run(cmd,capture_output=True,text=True,env=env,timeout=900)
        if result.returncode or not (db/"codeql-database.yml").is_file():
            raise RuntimeError("codeql_database_create_failed:"+result.stderr[-1000:])
    return db


def create_project_database(source_root, db_dir, *, build_cmd=None, language="c", std="c11", timeout=900):
    """Build an unknown project in an isolated copy and create a CodeQL database."""
    root=Path(source_root)
    if root.is_symlink() or not root.is_dir() or language not in {"c","c++"}:
        raise ValueError("invalid_database_source")
    root=root.resolve(strict=True)
    for current,dirs,files in os.walk(root,followlinks=False):
        dirs[:]=[name for name in dirs if name!=".git"]
        if any(os.path.islink(Path(current)/name) for name in dirs+files):
            raise ValueError("unsafe_database_source")
    db=Path(db_dir).resolve()
    db.parent.mkdir(parents=True,exist_ok=True)
    TMP_ROOT.mkdir(exist_ok=True)
    with TemporaryDirectory(dir=TMP_ROOT) as directory:
        work=Path(directory)
        src_copy=work/"src"
        shutil.copytree(root,src_copy,ignore=shutil.ignore_patterns(".git"))
        build=work/"build.sh"
        if build_cmd:
            build.write_text("set -e\ncd "+shlex.quote(str(src_copy))+"\n"+build_cmd+"\n")
        else:
            obj=work/"obj"
            obj.mkdir()
            sources=[]
            extensions={".c"} if language=="c" else {".cpp",".cc",".cxx"}
            for current,dirs,files in os.walk(src_copy):
                dirs[:]=sorted(name for name in dirs if not name.startswith("."))
                sources.extend(Path(current)/name for name in files
                               if Path(name).suffix in extensions and not name.startswith("."))
            sources=sorted(sources)
            if not sources:
                raise ValueError("empty_database_source")
            compiler="/usr/bin/clang-18" if language=="c" else "/usr/bin/clang++-18"
            includes=["-I"+shlex.quote(str(src_copy))]
            if (src_copy/"include").is_dir():
                includes.append("-I"+shlex.quote(str(src_copy/"include")))
            commands=[f"{compiler} -std={shlex.quote(std)} {' '.join(includes)} -c "
                      f"{shlex.quote(str(src))} -o {shlex.quote(str(obj/(str(i)+'.o')))}"
                      for i,src in enumerate(sources)]
            build.write_text("set -e\n"+"\n".join(commands)+"\n")
        cmd=[str(CODEQL_DIR/"codeql"/"codeql"),"database","create",str(db),
             "--language=cpp","--source-root="+str(src_copy),
             "--command=/bin/sh "+shlex.quote(str(build)),"--overwrite"]
        env={**os.environ,"CODEQL_ALLOW_INSTALLATION_ANYWHERE":"true"}
        result=subprocess.run(cmd,capture_output=True,text=True,env=env,timeout=timeout)
        if result.returncode or not (db/"codeql-database.yml").is_file():
            raise RuntimeError("codeql_database_create_failed:"+result.stderr[-1000:])
    return db
