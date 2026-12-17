"""Blind clause evaluation of one anonymized synthetic witness."""
import re


def anonymize_witness_source(source: str, *, target_function: str) -> str:
    if not isinstance(target_function, str) or not target_function.strip():
        raise ValueError("invalid_target_function")
    chars = []
    state = "code"
    escaped = False
    i = 0
    while i < len(source):
        char = source[i]
        following = source[i + 1] if i + 1 < len(source) else ""
        if state == "code":
            if char == "/" and following in {"/", "*"}:
                state = "line" if following == "/" else "block"
                chars.extend("  ")
                i += 2
                continue
            if char == '"':
                state = "string"
            elif char == "'":
                state = "character"
            chars.append(char)
        elif state == "line":
            if char == "\n":
                chars.append(char)
                state = "code"
            else:
                chars.append(" ")
        elif state == "block":
            if char == "*" and following == "/":
                chars.extend("  ")
                i += 2
                state = "code"
                continue
            chars.append("\n" if char == "\n" else " ")
        else:
            chars.append(char)
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif (state == "string" and char == '"') or (state == "character" and char == "'"):
                state = "code"
        i += 1
    stripped = "".join(chars)
    return re.sub(rf"\b{re.escape(target_function)}\b", "target_fn", stripped)


def blind_evaluate_hypothesis(client, hypothesis: dict, source: str, *,
                              target_function: str, max_tokens: int = 4096) -> dict:
    if (not isinstance(hypothesis, dict)
        or any(not isinstance(hypothesis.get(key), str) or not hypothesis[key].strip()
               for key in ("id", "sha256", "scope"))
        or not isinstance(hypothesis.get("clauses"), list)
        or not hypothesis["clauses"]
        or any(not isinstance(clause, dict)
               or any(not isinstance(clause.get(key), str) or not clause[key].strip()
                      for key in ("clause_id", "text"))
               for clause in hypothesis["clauses"])):
        raise ValueError("invalid_hypothesis_for_blind_eval")
    import json
    clauses = [{"clause_id": clause["clause_id"], "text": clause["text"]}
               for clause in hypothesis["clauses"]]
    allowed_ids = {clause["clause_id"] for clause in clauses}
    prompt = ("Evaluate this source against the supplied scope and clauses. "
              "Return one JSON object with cited_clause_id and verdict "
              "(vulnerable or safe). Cite a supplied clause_id. "
              "scope=" + json.dumps(hypothesis["scope"], ensure_ascii=False) +
              "; clauses=" + json.dumps(clauses, ensure_ascii=False) +
              "; source=\n" + anonymize_witness_source(
                  source, target_function=target_function))
    messages = [{"role": "user", "content": prompt}]
    for attempt in range(2):
        answer = client.ask(messages, max_tokens=max_tokens)
        if not isinstance(answer, dict):
            detail = "not_object"
        else:
            verdict = answer.get("verdict")
            clause_id = answer.get("cited_clause_id")
            if not isinstance(verdict, str) or verdict not in {"vulnerable", "safe"}:
                detail = f"invalid_verdict:{verdict}"
            elif not isinstance(clause_id, str) or clause_id not in allowed_ids:
                detail = f"invalid_clause_id:{clause_id}"
            else:
                return {"hypothesis_id": hypothesis["id"],
                        "hypothesis_sha256": hypothesis["sha256"],
                        "cited_clause_id": clause_id, "verdict": verdict}
        if attempt == 0:
            messages = [*messages, {"role": "user", "content":
                        "Previous response invalid: " + detail + ". Return the requested JSON object."}]
    raise ValueError("blind_eval_failed:" + detail)
