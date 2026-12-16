import csv
import hashlib
import json
from varyroot_v2.stage_d.pack_loader import load_packs
from varyroot_v2.stage_d.contract_overlay import render_overlay
from varyroot_v2.stage_d.paired_eval import paired_eval
from varyroot_v2.core.codeql import CSV_COLUMNS, decode_csv

def test_m0_pack_wiring(tmp_path):
    pack=tmp_path/"demo"
    pack.mkdir()
    (pack/"contract.qll").write_text("import cpp\n")
    (pack/"qlpack.yml").write_text("name: demo\ndependencies:\n  codeql/cpp-all: 12.2.0\n")
    meta={"slots":["a"],"slot_priorities":{"a":1},"default_priority":9,
          "contract_signatures":{"customNullableReturn":"FunctionCall call"},
          "contract_file":"contract.qll","csv_columns":list(CSV_COLUMNS)}
    (pack/"pack.json").write_text(json.dumps(meta))
    files=("pack.json","qlpack.yml","contract.qll")
    (pack/"SHA256SUMS").write_text("".join(hashlib.sha256((pack/f).read_bytes()).hexdigest()+"  "+f+"\n" for f in files))
    loaded=load_packs(tmp_path)
    assert len(loaded)==1
    discovery=tmp_path/"discover.csv"
    with discovery.open("w",newline="") as f:
        w=csv.writer(f);w.writerow(("kind","func_name","file","line","num_params","arg_indices_spec","flags","witness"))
        w.writerow(("defined_symbol","helper","x.c",1,0,"","",""))
        w.writerow(("nullable_resource","helper","x.c",1,0,"","","malloc"))
    assert 'hasName("helper")' in render_overlay(loaded[0],discovery)
    rows=[dict(zip(CSV_COLUMNS,["x.c","1","2","1","3","alert","","a","","f","","","",""]))]
    for name, content in (("q0",rows),("qstar",[])):
        with (tmp_path/(name+".csv")).open("w",newline="") as f:
            w=csv.DictWriter(f,fieldnames=CSV_COLUMNS);w.writeheader();w.writerows(content)
    assert paired_eval(loaded[0],tmp_path/"q0.csv",tmp_path/"qstar.csv")["pairs"][0]["q0"]
    assert len(decode_csv((tmp_path/"q0.csv").read_text()))==1
