"""Small validation contracts shared by independent stages."""
NPD_STANDARD_HOOKS = frozenset({"customNullableReturn", "customNullableOutputValue", "customNonnullArgument"})
ALLOWED_CONTRACT_HOOKS = NPD_STANDARD_HOOKS | frozenset({"customAllocCall", "customSafeAllocCall", "customFreeCall", "customReallocCall", "customFormatCall", "customFormatWrapperParam", "customSafeFormatTransform", "customBoundedCopyCall", "customAllocWriteSink", "customFixedBufWriteCall", "customMoveConsumeCall", "customOwnerInvalidateCall", "customStringViewCtor", "customVecMutateCall"})

def require(value, keys, name):
    if not isinstance(value, dict) or any(k not in value for k in keys):
        raise ValueError(f"invalid_{name}")
    return value

def validate_seed_bundle(value):
    require(value, ("status", "seed_id", "family", "language", "std", "oracle", "target_function", "harness_files", "toolchain", "source_sha256", "assumptions", "introduced_macros_and_stubs", "trigger_args", "benign_args", "oracle_observations", "s0", "hypotheses"), "seed_bundle")
    if (value["language"] not in {"c", "c++"} or not isinstance(value["harness_files"], dict)
        or set(value["harness_files"]) != {"before", "after"}
        or any(not isinstance(value.get(k),str) or not value[k].strip()
               for k in ("seed_id","family","std","oracle","target_function","source_sha256"))
        or not isinstance(value["toolchain"],dict)):
        raise ValueError("invalid_seed_metadata")
    def valid_clauses(item):
        return (isinstance(item,dict) and isinstance(item.get("scope"),str) and item["scope"].strip()
                and isinstance(item.get("clauses"),list) and bool(item["clauses"])
                and all(isinstance(c,dict) and isinstance(c.get("clause_id"),str) and c["clause_id"]
                        and isinstance(c.get("text"),str) and c["text"] for c in item["clauses"]))
    if not valid_clauses(value["s0"]) or value["s0"].get("id")!="S0" or not isinstance(value["hypotheses"],list) or not all(valid_clauses(h) and isinstance(h.get("id"),str) for h in value["hypotheses"]):
        raise ValueError("invalid_seed_hypotheses")
    if not isinstance(value["trigger_args"], list) or any(not isinstance(x, str) for x in value["trigger_args"]):
        raise ValueError("invalid_trigger_args")
    if not isinstance(value["benign_args"], list) or not value["benign_args"] or any(not isinstance(row, list) or any(not isinstance(x, str) for x in row) for row in value["benign_args"]):
        raise ValueError("invalid_benign_args")
    obs = require(value["oracle_observations"], ("before", "after"), "oracle_observations")
    if obs["before"] != "confirmed_trigger" or obs["after"] not in {"guarded_on_input", "remediated_on_input", "after_clean_run"}:
        raise ValueError("invalid_oracle_observations")
    if not isinstance(value["assumptions"], list) or not isinstance(value["introduced_macros_and_stubs"], list):
        raise ValueError("invalid_seed_bundle")
    return value

def validate_calibration_bundle(value):
    require(value, ("seed_id", "status", "hypotheses_and_predictions", "dynamic_observations", "static_proofs_and_split"), "calibration_bundle")
    split = require(value["static_proofs_and_split"], ("stage_c_split",), "static_proofs_and_split")["stage_c_split"]
    require(split, ("w_pos_ids", "w_neg_ids", "undetermined_ids"), "stage_c_split")
    if not isinstance(value["hypotheses_and_predictions"],dict) or not isinstance(value["dynamic_observations"],list) or any(not isinstance(split[k],list) or any(not isinstance(v,str) for v in split[k]) for k in ("w_pos_ids","w_neg_ids","undetermined_ids")):
        raise ValueError("invalid_calibration_bundle")
    return value

def validate_pack_meta(value):
    return require(value, ("slots", "slot_priorities", "default_priority", "contract_signatures", "contract_file"), "pack_meta")

def validate_paired_eval(value):
    return require(value, ("pairs",), "paired_eval")
