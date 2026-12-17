"""A3: fixed-input sanitizer oracle with executed-path evidence."""
import re
from pathlib import Path
from tempfile import TemporaryDirectory
from varyroot_v2.core.config import TMP_ROOT
from varyroot_v2.core.families import FAMILIES
from varyroot_v2.core.sandbox import compile_sanitizer, run_isolated, symbolize_sanitizer_log, measure_coverage_regions

def _ret(stdout):
    match = re.search(r"VR_RET=([^\s]+)", stdout)
    return match.group(1) if match else None

def _count(regions, line):
    hits = [r for r in regions if r[0] <= line <= r[2]]
    if not hits:
        return None
    return min(hits, key=lambda r:(r[2]-r[0],r[3]-r[1]))[4]

def observe(seed, pair):
    TMP_ROOT.mkdir(exist_ok=True)
    ext = ".cpp" if seed["language"] == "c++" else ".c"
    std = seed["meta"].get("std", "c11")
    response = pair["response"]
    profile = FAMILIES.get(seed["meta"].get("family"))
    with TemporaryDirectory(dir=TMP_ROOT) as directory:
        directory = Path(directory)
        paths = {}
        results = {}
        for side in ("before","after"):
            src = directory/("harness_"+side+ext)
            binary = directory/("harness_"+side+".bin")
            src.write_text(pair[side])
            compile_sanitizer(src, binary, language=seed["language"], std=std,
                              sanitizer_flags=getattr(profile,"sanitizer_flags",
                                                      ("-fsanitize=address,undefined",)))
            paths[side] = (src,binary)
        trigger = [str(x) for x in response["trigger_args"]]
        first = run_isolated(paths["before"][1], trigger)
        crash = symbolize_sanitizer_log(first.stderr, paths["before"][1],
                   target_fn_span=(*pair["before_span"],pair["target"]))
        if first.returncode == 0 or not crash["crash_kind"]:
            raise ValueError(f"before_not_confirmed_trigger:rc={first.returncode},kind={crash['crash_kind']}")
        sl = crash["crash_line"]
        if pair["target"] not in crash["crash_function"] and not (
            sl is not None and pair["before_span"][0] <= sl <= pair["before_span"][1]):
            raise ValueError("crash_outside_target")
        mapped = seed["mapping"].get(sl-pair["source_offset"]) if sl else None
        after_fault_line = mapped+pair["source_offset"] if mapped else None
        for args in response["benign_args"]:
            benign = run_isolated(paths["before"][1], [str(x) for x in args])
            if (benign.returncode != 0 or "runtime error:" in benign.stderr
                or "AddressSanitizer" in benign.stderr or "VR_RET=" not in benign.stdout):
                raise ValueError("before_benign_not_clean")
        fixed = run_isolated(paths["after"][1], trigger)
        if fixed.returncode or "runtime error:" in fixed.stderr or "AddressSanitizer" in fixed.stderr:
            raise ValueError("after_trigger_not_clean")
        for args in response["benign_args"]:
            benign = run_isolated(paths["after"][1], [str(x) for x in args])
            if benign.returncode or "runtime error:" in benign.stderr or "AddressSanitizer" in benign.stderr:
                raise ValueError("after_benign_not_clean")
        trigger_cov = measure_coverage_regions(paths["after"][0], trigger, language=seed["language"],
                                                std=std,target_function=pair["target"])
        benign_cov = measure_coverage_regions(paths["after"][0], response["benign_args"][0],
                                               language=seed["language"],std=std,target_function=pair["target"])
        regions_t,regions_b = trigger_cov["regions"],benign_cov["regions"]
        added_guard = any(_count(regions_t, line) is not None and _count(regions_t,line)>=1
                          and _count(regions_b,line)==0 for line in pair["after_added"])
        return_split = (_ret(trigger_cov["stdout"]) is not None and
                        _ret(benign_cov["stdout"]) is not None and
                        _ret(trigger_cov["stdout"]) != _ret(benign_cov["stdout"]) and
                        after_fault_line is not None and _count(regions_t,after_fault_line)==0)
        if profile and profile.require_benign_reaches_fault_line and after_fault_line is not None:
            benign_fault = _count(regions_b, after_fault_line)
            if benign_fault is None or benign_fault<1:
                raise ValueError("benign_does_not_reach_original_fault_line")
        both_ret = _ret(trigger_cov["stdout"]) is not None and _ret(benign_cov["stdout"]) is not None
        trigger_hit_added = any((_count(regions_t,line) or 0)>=1 for line in pair["after_added"])
        benign_hit_added = any((_count(regions_b,line) or 0)>=1 for line in pair["after_added"])
        trigger_fault = after_fault_line is not None and (_count(regions_t,after_fault_line) or 0)>=1
        benign_fault = after_fault_line is not None and (_count(regions_b,after_fault_line) or 0)>=1
        remediated = both_ret and ((bool(pair["after_added"]) and trigger_hit_added and
            (benign_hit_added if after_fault_line is None else benign_fault)) or
            (not pair["after_added"] and trigger_fault and benign_fault))
        status = ("guarded_on_input" if added_guard or return_split else
                  "remediated_on_input" if remediated else "after_clean_run")
        return {"before":"confirmed_trigger", "after":status,
                "scope_note":"fixed_input_and_executed_path_only" if status in {"guarded_on_input","remediated_on_input"} else None,
                "crash":crash, "after_fault_line":after_fault_line,
                "patch_added_lines":pair["after_added"],
                "trigger_return":_ret(trigger_cov["stdout"]), "benign_return":_ret(benign_cov["stdout"]),
                "trigger_regions":regions_t, "benign_regions":regions_b,
                "before_log":first.stderr, "after_log":fixed.stderr}
