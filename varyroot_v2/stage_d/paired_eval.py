"""Compare alert rows by exact keys and report optional bounded span overlap."""
import csv
from collections import Counter
from pathlib import Path

from varyroot_v2.core.schemas import validate_paired_eval
from .pack_loader import validate_csv_14col


def _key(row):
    return tuple(row[k] for k in ("path", "function", "sl", "sc", "el", "ec"))


def _alerts(path):
    validate_csv_14col(path)
    with Path(path).open(newline="") as source:
        return {_key(row): row for row in csv.DictReader(source) if row["kind"] == "alert"}


def _overlaps(left, right):
    if left[:2] != right[:2]:
        return False
    left_start = (int(left[2]), int(left[3]))
    left_end = (int(left[4]), int(left[5]))
    right_start = (int(right[2]), int(right[3]))
    right_end = (int(right[4]), int(right[5]))
    if left_start > left_end or right_start > right_end:
        raise ValueError("invalid_alert_span")
    return max(left_start, right_start) <= min(left_end, right_end)


def _baseline_span_comparison(qstar, baseline):
    matched_pairs = []
    qstar_matches = Counter()
    baseline_matches = Counter()
    for qstar_key in sorted(qstar):
        for baseline_key in sorted(baseline):
            if _overlaps(qstar_key, baseline_key):
                matched_pairs.append((qstar_key, baseline_key))
                qstar_matches[qstar_key] += 1
                baseline_matches[baseline_key] += 1

    ambiguous_qstar = {key for key,count in qstar_matches.items() if count>1}
    ambiguous_baseline = {key for key,count in baseline_matches.items() if count>1}
    pairs = []
    for qstar_key, baseline_key in matched_pairs:
        ambiguous = qstar_key in ambiguous_qstar or baseline_key in ambiguous_baseline
        pairs.append({
            "qstar": list(qstar_key),
            "baseline": list(baseline_key),
            "qstar_slot": qstar[qstar_key]["slot"],
            "baseline_slot": baseline[baseline_key]["slot"],
            "ambiguous": ambiguous,
        })

    return {
        "matching_unit": "alert_span_overlap_not_unique_bug",
        "qstar_alerts": len(qstar),
        "baseline_alerts": len(baseline),
        "matched_qstar_count": len(qstar_matches),
        "matched_baseline_count": len(baseline_matches),
        "only_in_qstar_spans": [list(key) for key in sorted(qstar.keys() - qstar_matches.keys())],
        "only_in_baseline_spans": [list(key) for key in sorted(baseline.keys() - baseline_matches.keys())],
        "matched_pairs": pairs,
        "ambiguous_qstar_keys": [list(key) for key in sorted(ambiguous_qstar)],
        "ambiguous_baseline_keys": [list(key) for key in sorted(ambiguous_baseline)],
    }


def paired_eval(pack, q0_csv, qstar_csv, external_baseline_csv=None):
    q0, qstar = _alerts(q0_csv), _alerts(qstar_csv)
    removed = q0.keys() - qstar.keys()
    retained = q0.keys() & qstar.keys()
    added = qstar.keys() - q0.keys()
    pairs = []
    for key in sorted(q0.keys() | qstar.keys()):
        row = qstar.get(key, q0.get(key))
        slot = row["slot"]
        pairs.append({
            "span": key,
            "slot": slot,
            "priority": pack["slot_priorities"].get(slot, pack["default_priority"]),
            "q0": key in q0,
            "qstar": key in qstar,
        })
    result = {
        "pairs": pairs,
        "removed_by_calibration": [list(key) for key in sorted(removed)],
        "retained": [list(key) for key in sorted(retained)],
        "slots": pack["slots"],
        "summary": {
            "q0_alerts": len(q0),
            "qstar_alerts": len(qstar),
            "removed_count": len(removed),
            "added_by_calibration_count": len(added),
            "retained_count": len(retained),
            "qstar_by_slot": dict(sorted(Counter(row["slot"] for row in qstar.values()).items())),
        },
    }
    if external_baseline_csv is not None:
        baseline = _alerts(external_baseline_csv)
        result["only_in_qstar"] = [list(key) for key in sorted(qstar.keys() - baseline.keys())]
        result["only_in_baseline"] = [list(key) for key in sorted(baseline.keys() - qstar.keys())]
        result["baseline_span_comparison"] = _baseline_span_comparison(qstar, baseline)
    return validate_paired_eval(result)
