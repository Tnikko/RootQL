"""Budgeted JSON-only DeepSeek client; no secret is persisted."""
import http.client
import json
import re
import stat
import time
from urllib.error import HTTPError, URLError
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, urlopen
from .config import PROJECT_ROOT

ENDPOINT = "https://api.deepseek.com/chat/completions"
RATES = {"hit": .006, "miss": .3, "output": 1.2}
_RETRY_DELAYS = (1.0, 3.0)
_TRANSIENT_HTTP_CODES = frozenset({429, 500, 502, 503, 504})
_REDACT = re.compile(r"https?://[^\s\"'<>]+|\bCVE-\d{4}-\d{4,}\b|\bGHSA-[a-z0-9-]+\b", re.I)

class BudgetCapReached(RuntimeError):
    pass

def private_key(path):
    path = Path(path).resolve(strict=True)
    if path.is_relative_to(PROJECT_ROOT) or stat.S_IMODE(path.stat().st_mode) & 0o077:
        raise PermissionError("private_key_outside_project_required")
    key = path.read_text().strip()
    if not key.startswith("sk-") or "\n" in key:
        raise ValueError("invalid_private_key_shape")
    return key

def parse_content(content):
    content = content.strip()
    match = re.fullmatch(r"```(?:json)?\s*(.*?)\s*```", content, re.I | re.S)
    value = json.loads(match.group(1) if match else content)
    if not isinstance(value, dict):
        raise ValueError("response_must_be_json_object")
    return value

def usage_tokens(raw):
    prompt = int(raw.get("prompt_tokens", raw.get("input_tokens", 0)))
    output = int(raw.get("completion_tokens", raw.get("output_tokens", 0)))
    detail = raw.get("prompt_tokens_details") or {}
    hit = int(raw.get("prompt_cache_hit_tokens", detail.get("cached_tokens", 0)))
    miss = int(raw.get("prompt_cache_miss_tokens", prompt-hit))
    if min(hit, miss, output) < 0 or hit+miss != prompt:
        raise ValueError("invalid_token_usage")
    return {"hit":hit, "miss":miss, "output":output}

def estimate_usd(tokens):
    # Peak prices are conservative for a hard spending cap.
    return sum(tokens[k]*RATES[k] for k in RATES)/1_000_000

class Client:
    def __init__(self, key_path, max_usd, ledger_path):
        self.key_path = Path(key_path)
        self.max_usd = float(max_usd)
        self.ledger_path = Path(ledger_path)
        self.spent = 0.0
        self.calls = 0
        self.ledger = []
        if self.ledger_path.exists():
            self.ledger = json.loads(self.ledger_path.read_text())
            self.spent = sum(x["usd"] for x in self.ledger)
            self.calls = len(self.ledger)

    def ask(self, messages, *, max_tokens=4096, reasoning_effort="high"):
        if reasoning_effort not in {"low", "high"}:
            raise ValueError("invalid_reasoning_effort")
        cleaned = [{"role":m["role"], "content":_REDACT.sub("[redacted]", m["content"])} for m in messages]
        if not any("JSON" in m["content"] for m in cleaned):
            cleaned.insert(0, {"role":"system", "content":"Return one JSON object."})
        body = {"model":"deepseek-flash", "messages":cleaned, "thinking":{"type":"enabled"},
                "reasoning_effort":reasoning_effort, "response_format":{"type":"json_object"}, "max_tokens":max_tokens}
        wire = json.dumps(body).encode()
        reserve = estimate_usd({"hit":0, "miss":len(wire)+256, "output":max_tokens})
        if self.spent+reserve > self.max_usd:
            raise BudgetCapReached("budget_cap_reached")
        req = Request(ENDPOINT, wire, {"Content-Type":"application/json",
                      "Authorization":"Bearer "+private_key(self.key_path)})
        for attempt in range(1+len(_RETRY_DELAYS)):
            try:
                with urlopen(req, timeout=420) as response:
                    payload = json.load(response)
                break
            except HTTPError as exc:
                if exc.code in _TRANSIENT_HTTP_CODES and attempt<len(_RETRY_DELAYS):
                    time.sleep(_RETRY_DELAYS[attempt])
                    continue
                raise RuntimeError("llm_transport_HTTPError") from None
            except (URLError, http.client.HTTPException, TimeoutError, OSError) as exc:
                if attempt<len(_RETRY_DELAYS):
                    time.sleep(_RETRY_DELAYS[attempt])
                    continue
                raise RuntimeError("llm_transport_"+type(exc).__name__) from None
            except Exception as exc:
                # Never include headers or response bodies in error logs.
                raise RuntimeError("llm_transport_"+type(exc).__name__) from None
        choice = payload["choices"][0]
        truncated = choice.get("finish_reason") == "length"
        tokens = usage_tokens(payload["usage"])
        cost = estimate_usd(tokens)
        self.spent += cost
        self.calls += 1
        self.ledger.append({"utc":datetime.now(timezone.utc).isoformat(), "usage":tokens, "usd":cost})
        self.ledger_path.parent.mkdir(parents=True, exist_ok=True)
        self.ledger_path.write_text(json.dumps(self.ledger, indent=2)+"\n")
        if self.spent > self.max_usd:
            raise BudgetCapReached("budget_cap_reached")
        if truncated:
            raise ValueError("truncated_llm_response")
        return parse_content(choice["message"]["content"])
