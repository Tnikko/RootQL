import csv
from varyroot_v2.core.codeql import CSV_COLUMNS
from varyroot_v2.stage_d.paired_eval import paired_eval
PACK={"slots":["a","b"],"slot_priorities":{"a":1},"default_priority":9}
def csvfile(p,rows):
    with p.open("w",newline="") as f:
        w=csv.DictWriter(f,fieldnames=CSV_COLUMNS);w.writeheader();w.writerows(rows)
    return p
def alert(sl,sc,el,ec,slot="a",function="f",kind="alert"):
    return {**dict.fromkeys(CSV_COLUMNS,""),"path":"x.c","function":function,"sl":str(sl),"sc":str(sc),"el":str(el),"ec":str(ec),"slot":slot,"kind":kind}
def test_summary(tmp_path):
    q0=csvfile(tmp_path/"q0.csv",[alert(10,2,10,5),alert(20,1,20,3,"b"),alert(90,1,90,2,kind="other")])
    qs=csvfile(tmp_path/"qs.csv",[alert(10,2,10,5),alert(10,3,10,5,"b"),alert(10,3,10,5,"b")])
    r=paired_eval(PACK,q0,qs)
    assert len(r["pairs"])==3
    assert r["removed_by_calibration"]==[["x.c","f","20","1","20","3"]]
    assert r["retained"]==[["x.c","f","10","2","10","5"]]
    assert r["summary"]=={"q0_alerts":2,"qstar_alerts":2,"removed_count":1,"added_by_calibration_count":1,"retained_count":1,"qstar_by_slot":{"a":1,"b":1}}
    assert "baseline_span_comparison" not in r
def test_baseline_many_to_one(tmp_path):
    q0=csvfile(tmp_path/"q0.csv",[])
    qs=csvfile(tmp_path/"qs.csv",[alert(9,10,10,2),alert(10,3,10,8,"b"),alert(20,1,20,2)])
    base=csvfile(tmp_path/"base.csv",[alert(10,2,10,5,"base"),alert(20,3,20,5,"base"),alert(10,2,10,5,"base",function="g")])
    r=paired_eval(PACK,q0,qs,base); c=r["baseline_span_comparison"]
    first=["x.c","f","9","10","10","2"];second=["x.c","f","10","3","10","8"];broad=["x.c","f","10","2","10","5"]
    assert c["matching_unit"]=="alert_span_overlap_not_unique_bug"
    assert (c["qstar_alerts"],c["baseline_alerts"],c["matched_qstar_count"],c["matched_baseline_count"])==(3,3,2,1)
    assert c["matched_pairs"]==[{"qstar":second,"baseline":broad,"qstar_slot":"b","baseline_slot":"base","ambiguous":True},{"qstar":first,"baseline":broad,"qstar_slot":"a","baseline_slot":"base","ambiguous":True}]
    assert c["ambiguous_qstar_keys"]==[]
    assert c["ambiguous_baseline_keys"]==[broad]
    assert c["only_in_qstar_spans"]==[["x.c","f","20","1","20","2"]]
    assert c["only_in_baseline_spans"]==[["x.c","f","20","3","20","5"],["x.c","g","10","2","10","5"]]
    assert len(r["only_in_qstar"])==3
    assert len(r["only_in_baseline"])==3

def test_baseline_one_to_many(tmp_path):
    q0=csvfile(tmp_path/"q0.csv",[])
    qs=csvfile(tmp_path/"qs.csv",[alert(5,1,5,9)])
    base=csvfile(tmp_path/"base.csv",[alert(5,1,5,3,"base"),alert(5,7,5,9,"base")])
    c=paired_eval(PACK,q0,qs,base)["baseline_span_comparison"]
    assert c["matched_qstar_count"]==1
    assert c["matched_baseline_count"]==2
    assert len(c["matched_pairs"])==2
    assert all(pair["ambiguous"] for pair in c["matched_pairs"])
    assert c["ambiguous_qstar_keys"]==[["x.c","f","5","1","5","9"]]
    assert c["ambiguous_baseline_keys"]==[]
