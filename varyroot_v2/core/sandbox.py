"""Disposable offline compiler, execution, symbolization and coverage primitives."""
import json
import hashlib
import os
import re
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from .config import CLANG, CLANGXX, COV, PROFDATA, SANDBOX_IMAGE, SYMBOLIZER, TMP_ROOT

SANITIZER_FLAGS = ("-O1", "-fno-inline", "-fno-sanitize-recover=undefined", "-fsanitize=address,undefined")
COVERAGE_FLAGS = ("-O0", "-fprofile-instr-generate", "-fcoverage-mapping")

def _compile_flags(language, std, coverage=False, sanitizer_flags=("-fsanitize=address,undefined",)):
    flags = ["-std="+std, "-g", "-fno-omit-frame-pointer"]
    flags.extend(COVERAGE_FLAGS if coverage else (*SANITIZER_FLAGS[:-1], *sanitizer_flags))
    if language == "c":
        flags.append("-Werror=implicit-function-declaration")
    return flags

def dump_ast_json(src, *, language="c", std="c11", target_function=None):
    src = Path(src).resolve(strict=True)
    compiler = CLANGXX if language == "c++" else CLANG
    command = [str(compiler), "-fsyntax-only", "-std="+std, "-Xclang", "-ast-dump=json"]
    if language == "c++" and target_function:
        command += ["-Xclang", "-ast-dump-filter="+target_function]
    result = subprocess.run([*command, str(src)],
                            text=True, capture_output=True, timeout=120,
                            cwd=src.parent, env={**os.environ, "TMPDIR":str(src.parent)})
    if result.returncode:
        raise ValueError("ast_compile_failed:"+result.stderr[-1000:])
    if language == "c++" and target_function:
        decoder = json.JSONDecoder()
        matches = []
        offset = 0
        while offset < len(result.stdout):
            while offset < len(result.stdout) and result.stdout[offset].isspace():
                offset += 1
            if offset == len(result.stdout):
                break
            node, offset = decoder.raw_decode(result.stdout, offset)
            if node.get("kind") in ("FunctionDecl","CXXMethodDecl","CXXConstructorDecl","CXXDestructorDecl") and node.get("name") == target_function:
                matches.append(node)
        return {"inner": matches}
    return json.loads(result.stdout)

def toolchain_metadata(src, *, language="c", std="c11", coverage=False,
                       sanitizer_flags=("-fsanitize=address,undefined",)):
    src = Path(src)
    compiler = CLANGXX if language == "c++" else CLANG
    version = subprocess.run([str(compiler), "--version"], text=True, capture_output=True, check=True, timeout=10)
    return {"compiler":str(compiler), "version":version.stdout.splitlines()[0],
            "flags":_compile_flags(language,std,coverage,sanitizer_flags),
            "source_sha256":hashlib.sha256(src.read_bytes()).hexdigest()}

def _temp():
    TMP_ROOT.mkdir(exist_ok=True)
    return TemporaryDirectory(dir=TMP_ROOT)

def _docker(args, *, timeout=90):
    return subprocess.run(["docker", "run", "--rm", "--network", "none", "--read-only", *args],
                          text=True, errors="replace", capture_output=True, timeout=timeout)

def compile_sanitizer(src, out_bin, *, language="c", std="c11",
                      sanitizer_flags=("-fsanitize=address,undefined",), coverage=False):
    src, out_bin = Path(src).resolve(), Path(out_bin).resolve()
    compiler = CLANGXX if language == "c++" else CLANG
    if src.parent != out_bin.parent:
        raise ValueError("source_and_binary_must_share_temporary_directory")
    flags = _compile_flags(language, std, coverage, sanitizer_flags)
    result = subprocess.run([str(compiler), *flags, str(src), "-o", str(out_bin)],
                            text=True, capture_output=True, timeout=90,
                            cwd=src.parent, env={**os.environ, "TMPDIR":str(src.parent)})
    if result.returncode or not out_bin.is_file():
        raise RuntimeError("compile_failed: "+result.stderr[-3000:])
    return result

def run_isolated(binary, args, *, timeout=60, prof_dir=None):
    binary = Path(binary).resolve()
    mounts = ["--user", f"{os.getuid()}:{os.getgid()}", "--tmpfs", "/tmp:rw,size=64m", "--ulimit", "core=0",
              "-v", f"{binary.parent}:/bin-ro:ro",
              "-e", "UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1:symbolize=0:disable_coredump=1",
              "-e", "ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:symbolize=0:disable_coredump=1"]
    if prof_dir is not None:
        profile = Path(prof_dir).resolve()
        mounts += ["-v", f"{profile}:/prof:rw", "-e", "LLVM_PROFILE_FILE=/prof/run.profraw"]
    return _docker([*mounts, "--entrypoint", f"/bin-ro/{binary.name}", SANDBOX_IMAGE,
                    *map(str, args)], timeout=timeout)

def _symbol(binary, offset):
    result = subprocess.run([str(SYMBOLIZER), "-e", str(binary), offset], text=True,
                            capture_output=True, timeout=10)
    lines = result.stdout.splitlines()
    if len(lines) < 2:
        return ("", "", None, None)
    loc = re.match(r"(.+):(\d+):(\d+)", lines[1])
    return (lines[0], loc.group(1) if loc else "", int(loc.group(2)) if loc else None,
            int(loc.group(3)) if loc else None)

def symbolize_sanitizer_log(raw_log, binary, *, target_fn_span=None):
    kind = None
    line = col = None
    file = function = ""
    ub = re.search(r"([^\s:]+):(\d+):(\d+): runtime error: ([^\n]+)", raw_log)
    if ub:
        file, line, col, kind = ub.group(1), int(ub.group(2)), int(ub.group(3)), "ubsan:"+ub.group(4)
    else:
        match = re.search(r"SUMMARY: AddressSanitizer: ([\w-]+)", raw_log)
        if match:
            kind = "asan:"+match.group(1)
    primary = re.split(r"\n(?:freed by thread|previously allocated by thread|SUMMARY:)", raw_log, maxsplit=1)[0]
    frames = re.findall(r"\(/bin-ro/[^)]+\+(0x[0-9a-fA-F]+)\)", primary)
    if not frames:
        frames = re.findall(r"/bin-ro/[^\s()]+\+(0x[0-9a-fA-F]+)", primary)
    if not frames:
        frames = re.findall(r"\(/bin-ro/[^)]+\+(0x[0-9a-fA-F]+)\)", raw_log)
    if not frames:
        frames = re.findall(r"/bin-ro/[^\s()]+\+(0x[0-9a-fA-F]+)", raw_log)
    def _is_sys(path):
        return bool(path) and os.path.normpath(path).startswith(("/usr/include/", "/usr/lib/", "/lib/", "/lib64/"))
    resolved = [_symbol(binary, offset) for offset in frames]
    selected = None
    if target_fn_span:
        start, end, target = target_fn_span
        selected = next(((fn, path, sl, sc) for fn, path, sl, sc in resolved
                         if fn and fn != "??" and sl and not path.endswith(".o") and not _is_sys(path) and
                         (target in fn or sl is not None and start <= sl <= end)), None)
    if selected is None:
        runtime = ("__interceptor_", "___interceptor_", "__asan_", "__sanitizer_", "printf_common")
        libc = {"free", "malloc", "calloc", "realloc", "memcpy", "memmove",
                "memset", "strcpy", "strncpy", "strcat", "strcmp", "strncmp",
                "strlen", "memcmp", "snprintf", "vsnprintf", "printf", "fprintf",
                "sprintf", "vprintf", "vfprintf", "vsprintf"}
        for index, (fn, path, sl, sc) in enumerate(resolved):
            if not fn or fn == "??":
                continue
            if (fn.startswith(runtime) or not sl or not path or path == "??"
                or path.endswith(".o") or _is_sys(path)
                or "compiler-rt" in path or "libsanitizer" in path
                or fn in libc and any(
                    other_fn and other_fn != "??" and not other_fn.startswith(runtime)
                    and other_path and other_path != "??"
                    and not _is_sys(other_path)
                    and "compiler-rt" not in other_path
                    and "libsanitizer" not in other_path
                    for other_fn, other_path, _, _ in resolved[index+1:])):
                continue
            selected = (fn, path, sl, sc)
            break
    if selected is None:
        selected = next((frame for frame in resolved if frame[0] and frame[0] != "??"), None)
    if selected:
        function, path, sl, sc = selected
        if not file or _is_sys(file) or (kind and kind.startswith("asan:")):
            file, line, col = path, sl, sc
    if not function and target_fn_span and line is not None:
        start, end, target = target_fn_span
        if start <= line <= end:
            function = target
    return {"crash_kind":kind, "crash_function":function, "crash_file":file,
            "crash_line":line, "crash_col":col}

def measure_coverage_regions(src, args, *, language="c", std="c11", target_function):
    with _temp() as directory:
        directory = Path(directory)
        source = directory / ("harness.cpp" if language == "c++" else "harness.c")
        source.write_text(Path(src).read_text())
        binary = directory / "coverage.bin"
        compile_sanitizer(source, binary, language=language, std=std, coverage=True)
        result = run_isolated(binary, args, prof_dir=directory)
        if result.returncode or not (directory/"run.profraw").exists():
            raise RuntimeError("coverage_run_failed: "+result.stderr[-2000:])
        subprocess.run([str(PROFDATA), "merge", "-sparse", str(directory/"run.profraw"),
                        "-o", str(directory/"run.profdata")], check=True, capture_output=True)
        exported = subprocess.run([str(COV), "export", "-instr-profile="+str(directory/"run.profdata"),
                                   str(binary)], check=True, text=True, capture_output=True)
        data = json.loads(exported.stdout)
        regions = []
        for unit in data["data"]:
            files = unit["files"]
            for fn in unit["functions"]:
                if not any(Path(files[r[5]]["filename"]).name == source.name
                           for r in fn["regions"]):
                    continue
                name = fn["name"]
                if language == "c++":
                    name = subprocess.run(["/usr/bin/c++filt", "-p", name],
                                          check=True, capture_output=True, text=True).stdout.strip()
                if not (name == target_function or name.endswith(":" + target_function)):
                    continue
                for region in fn["regions"]:
                    if region[7] == 0 and Path(files[region[5]]["filename"]).name == source.name:
                        regions.append(region)
        return {"regions":regions, "stdout":result.stdout, "stderr":result.stderr, "exit_code":result.returncode}
