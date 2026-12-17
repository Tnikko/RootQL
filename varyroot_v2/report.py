"""Deterministic findings, SARIF, and Markdown output for unified scans."""
import csv
import json
from pathlib import Path


def write_scan_reports(stage_d_report, out_dir, *, packs_dir=None, source_root=None):
    out=Path(out_dir)
    out.mkdir(parents=True,exist_ok=True)
    root=Path(source_root).resolve(strict=True) if source_root is not None else None
    findings={}
    families={}
    pack_meta_by_key={}
    if packs_dir is not None:
        for directory in sorted(Path(packs_dir).iterdir()):
            if directory.is_symlink() or not directory.is_dir():
                continue
            meta_path=directory/'pack.json'
            if meta_path.is_file():
                meta=json.loads(meta_path.read_text())
                pack_meta_by_key[directory.name]=meta
                pack_meta_by_key[meta.get('pack_key') or directory.name]=meta
    for pack_key in sorted(stage_d_report["packs"]):
        meta=pack_meta_by_key.get(pack_key)
        family=meta.get('family',pack_key) if meta is not None else pack_key
        rule_group=family if isinstance(family,str) and family.strip() else pack_key
        families[pack_key]=rule_group
        track="q0" if stage_d_report["packs"][pack_key].get("pack_mode","paired")=="q0_only" else "qstar"
        with (out/pack_key/(track+".csv")).open(newline="") as stream:
            for row in csv.DictReader(stream):
                if row["kind"]!="alert":
                    continue
                finding={"family":family,"pack_key":pack_key,"slot":row["slot"],
                         "path":row["path"],"sl":int(row["sl"]),"sc":int(row["sc"]),
                         "el":int(row["el"]),"ec":int(row["ec"]),
                         "function":row["function"],"source_call":row["source_call"]}
                if meta is not None and meta.get('family') is None:
                    finding.update(rule_group=rule_group,mode=meta.get('mode','legacy'),
                                   seed_id=meta.get('seed_id'),
                                   native_fault_property=meta.get('native_fault_property'),
                                   language=meta.get('language'),std=meta.get('std'),
                                   calibration_bundle_sha256=meta.get('calibration_bundle_sha256'),
                                   s_star_winner_sha256=meta.get('s_star_winner_sha256'))
                key=(pack_key,finding["path"],finding["sl"],finding["sc"],
                     finding["el"],finding["ec"],finding["slot"],finding["function"])
                if root is not None:
                    raw=root/finding["path"]
                    target=raw.resolve()
                    if raw.is_symlink() or target.is_symlink() or not target.is_file() or not target.is_relative_to(root):
                        raise ValueError("unsafe_report_source")
                    lines=target.read_text(errors="replace").splitlines()
                    finding["snippet"]="\n".join(lines[max(0,finding["sl"]-2):finding["sl"]+1])
                findings[key]=finding
    ordered=sorted(findings.values(),key=lambda f:(f.get("rule_group",f["family"]),f["path"],f["sl"],f["sc"],f["slot"],f["pack_key"]))
    by_family={family:sum(f.get("rule_group",f["family"])==family for f in ordered)
               for family in sorted(set(families.values()))}
    payload={"total_findings":len(ordered),"by_family":by_family,"findings":ordered}
    (out/"findings.json").write_text(json.dumps(payload,ensure_ascii=False,sort_keys=True,indent=2)+"\n")
    rule_ids=sorted({f.get("rule_group",f["family"])+"/"+f["slot"] for f in ordered})
    results=[]
    for finding in ordered:
        results.append({"ruleId":finding.get("rule_group",finding["family"])+"/"+finding["slot"],
                        "level":"warning",
                        "message":{"text":"VaryRoot v2 "+finding.get("rule_group",finding["family"])+" finding in "+finding["function"]},
                        "locations":[{"physicalLocation":{
                            "artifactLocation":{"uri":finding["path"]},
                            "region":{"startLine":finding["sl"],"startColumn":finding["sc"],
                                      "endLine":finding["el"],"endColumn":finding["ec"]}}}]})
    sarif={"$schema":"https://json.schemastore.org/sarif-2.1.0.json",
           "version":"2.1.0","runs":[{"tool":{"driver":{"name":"VaryRoot v2",
                     "rules":[{"id":rule_id} for rule_id in rule_ids]}},
                     "results":results}]}
    (out/"findings.sarif").write_text(json.dumps(sarif,ensure_ascii=False,sort_keys=True,indent=2)+"\n")
    lines=["# VaryRoot v2 scan summary","","Total findings: "+str(len(ordered)),"",
           "| Family | Pack key | Q0 alerts | Q* alerts | Delta% (Q* vs Q0) | Overlay clauses | Primary wall_seconds |",
           "|---|---|---:|---:|---:|---|---:|"]
    for pack_key,item in sorted(stage_d_report["packs"].items(),key=lambda pair:(families[pair[0]],pair[0])):
        q0=item["q0"]["alert_count"] if item["q0"] is not None else None
        qstar=item["qstar"]["alert_count"] if item["qstar"] is not None else None
        delta=f"{(qstar-q0)/q0*100:.2f}%" if q0 and qstar is not None else "\u2014"
        clauses=", ".join(f"{name}={count}" for name,count in sorted(item["overlay_clause_counts"].items())) or "\u2014"
        primary=item["q0"] if item.get("pack_mode","paired")=="q0_only" else item["qstar"]
        lines.append(f"| {families[pack_key]} | {pack_key} | {q0 if q0 is not None else '—'} | {qstar if qstar is not None else '—'} | {delta} | {clauses} | {primary['receipt']['wall_seconds']} |")
    lines.extend(["","## Findings",""])
    for finding in ordered[:50]:
        lines.append(f"- {finding['path']}:{finding['sl']} {finding.get('rule_group',finding['family'])}/{finding['slot']} ({finding['function']})")
    if len(ordered)>50:
        lines.append(f"- Showing 50 of {len(ordered)} findings; complete list: {out/'findings.json'}")
    if not ordered:
        lines.append("- None")
    (out/"summary.md").write_text("\n".join(lines)+"\n")
    return payload
