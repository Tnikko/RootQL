"""A0-A4 orchestration with bounded A1 retries and honest terminal status."""
import json
from pathlib import Path
from varyroot_v2.core.schemas import validate_seed_bundle
from varyroot_v2.core.sandbox import toolchain_metadata
from varyroot_v2.core.llm import BudgetCapReached
from varyroot_v2.core.families import FAMILIES
from varyroot_v2.stage_a.intake import load_seed
from varyroot_v2.stage_a.harness import assemble, check_harness
from varyroot_v2.stage_a.oracle import observe
from varyroot_v2.stage_a.hypothesis import generate

def run(seed_dir, out, client, *, max_tokens=16384):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    seed = load_seed(seed_dir)
    flags = getattr(FAMILIES.get(seed["meta"].get("family")),
                    "sanitizer_flags",("-fsanitize=address,undefined",))
    diagnostic = ""
    attempt_diagnostics = []
    for attempt in range(3):
        prompt = ("Return a JSON object with prefix, stubs, driver_main, trigger_args (array of strings), "
                  "benign_args (nonempty array of arrays of strings), target_expr, assumptions (array). "
                  "Do not output or modify the target function body. Put all external function definitions "
                  "called by the target in stubs, not prefix. Prefix may contain headers, types, globals and "
                  "prototypes. Every external function defined in stubs must have a forward function prototype declaration in prefix, without a function body. "
                  "driver_main itself must literally contain VR_RET= and print VR_RET=<integer> on clean runs. "
                  "Never use #define for any identifier appearing inside the target function body; declare integer constants with enum, string constants with static const char[], and function-like helpers as forward prototypes in prefix with definitions in stubs. "
                  "If the bug leaves a dangling pointer or stale state that manifests on repeated calls (such as cleanup without clearing a pointer field), call the target function appropriately (e.g., twice on the same object in driver_main) so before triggers ASan/UBSan inside the target while after succeeds cleanly. "
                  "Before source:\n"+seed["before"]+"\nAfter source:\n"+seed["after"]+
                  "\nTarget:"+seed["meta"]["target_function"]+
                  "\nDiagnostic from previous attempt:"+diagnostic+"\nJSON only.")
        if any("unsigned-integer-overflow" in flag for flag in flags):
            prompt += (" Compilation enables -fsanitize=unsigned-integer-overflow; "
                       "parse 64-bit unsigned driver_main arguments with "
                       "strtoull(argv[1], NULL, 10) from decimal strings, and do not "
                       "write unsigned underflow such as 0UL - 1UL in driver_main or stubs.")
        if seed["meta"].get("family") == "fmtstr":
            prompt += (" The sanitizer oracle requires a real ASan/UBSan crash on before; "
                       "pass argv[1] directly as the format string with a writable output buffer "
                       "(e.g. char out[64]) and use a multi-specifier trigger such as "
                       "\"%s%s%s%s%s%s%s%s\" (not \"%x\" or a single \"%s\") and a plain benign "
                       "string such as [[\"hello\"]].")
        if any("-ftrivial-auto-var-init" in flag for flag in flags):
            prompt += (" Compilation enables -ftrivial-auto-var-init=pattern so dereferencing an "
                       "uninitialized local pointer triggers a deterministic sanitizer crash; "
                       "on the initialized benign path, stub helpers must return a valid non-NULL pointer.")
        try:
            response = client.ask([{"role":"user","content":prompt}],max_tokens=max_tokens)
            pair = assemble(seed,response)
            check_harness(pair,seed)
            observation = observe(seed,pair)
            if observation["after"] not in {"guarded_on_input", "remediated_on_input"}:
                raise ValueError("after_clean_run")
            hypotheses = generate(client,seed,response["assumptions"],observation,max_tokens)
            ext = ".cpp" if seed["language"]=="c++" else ".c"
            before_name, after_name = "harness_before"+ext, "harness_after"+ext
            (out/before_name).write_text(pair["before"])
            (out/after_name).write_text(pair["after"])
            bundle = {"status":"ready_for_stage_b", "seed_id":Path(seed_dir).name,
                      "family":seed["meta"]["family"], "language":seed["language"],
                      "std":seed["meta"].get("std","c11"), "oracle":getattr(FAMILIES.get(seed["meta"]["family"]), "oracle", "ubsan_asan"),
                      "target_function":seed["meta"]["target_function"],
                      "harness_files":{"before":before_name,"after":after_name},
                      "toolchain":toolchain_metadata(out/after_name,language=seed["language"],std=seed["meta"].get("std","c11"),
                                                     sanitizer_flags=flags),
                      "source_sha256":seed["source_sha256"],
                      "assumptions":response["assumptions"],
                      "introduced_macros_and_stubs":[response["prefix"],response["stubs"]],
                      "trigger_args":response["trigger_args"],"benign_args":response["benign_args"],
                      "oracle_observations":{k:v for k,v in observation.items()
                          if k not in ("before_log","after_log","trigger_regions","benign_regions")},
                      "s0":hypotheses["s0"],"hypotheses":hypotheses["hypotheses"]}
            validate_seed_bundle(bundle)
            (out/"seed_bundle.json").write_text(json.dumps(bundle,indent=2)+"\n")
            (out/"oracle-observations.json").write_text(json.dumps(
                {k:v for k,v in observation.items() if k not in ("before_log","after_log")},indent=2)+"\n")
            (out/"sanitizer-before.log").write_text(observation["before_log"])
            (out/"sanitizer-after.log").write_text(observation["after_log"])
            return bundle
        except BudgetCapReached:
            raise
        except (ValueError, RuntimeError) as exc:
            diagnostic = str(exc)[:500]
            attempt_diagnostics.append(diagnostic)
    bundle = {"status":"harness_failed","diagnostic":diagnostic,"attempts":3,
              "attempt_diagnostics":attempt_diagnostics}
    (out/"seed_bundle.json").write_text(json.dumps(bundle,indent=2)+"\n")
    return bundle
