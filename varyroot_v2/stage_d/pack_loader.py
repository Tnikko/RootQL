"""Load packs through the shared frozen-pack verifier."""
from pathlib import Path
import re
from varyroot_v2.core.pack_verify import verify_pack_dir, validate_csv_14col


def load_packs(root):
    packs=[]
    for path in sorted(Path(root).iterdir()):
        if path.is_symlink():
            raise ValueError("unsafe_pack_entry")
        if (path/"pack.json").is_file():
            packs.append(verify_pack_dir(path))
    return packs

def safe_name(value, *, pack_key=False, query=False):
    if (not isinstance(value,str) or not value or value in {".","..","api.txt"}
        or Path(value).name!=value or "/" in value or "\\" in value
        or (pack_key and not re.fullmatch(r"[A-Za-z0-9._-]+",value))
        or (query and not value.endswith(".ql"))):
        raise ValueError("unsafe_stage_d_name")
    return value
