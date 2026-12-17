"""Declarative metadata for the supported analysis families."""
from dataclasses import dataclass
import re

from .schemas import ALLOWED_CONTRACT_HOOKS, NPD_STANDARD_HOOKS

ALL_HOOK_SIGNATURES = {
    "customNullableReturn": "FunctionCall call",
    "customNullableOutputValue": "Expr value, string slot",
    "customNonnullArgument": "FunctionCall call, int index",
    "customAllocCall": "FunctionCall call, int sizeIndex",
    "customSafeAllocCall": "FunctionCall call",
    "customFreeCall": "FunctionCall call, int argIndex",
    "customReallocCall": "FunctionCall call, int ptrIndex",
    "customFormatCall": "FunctionCall call, int fmtIndex",
    "customFormatWrapperParam": "Parameter p",
    "customSafeFormatTransform": "FunctionCall call, int srcArgIndex",
    "customBoundedCopyCall": "FunctionCall call, int dstIndex, int srcIndex, int lenIndex",
    "customAllocWriteSink": "FunctionCall call, int dstIndex, int lenIndex",
    "customFixedBufWriteCall": "FunctionCall call, int dstIndex, int lenIndex",
    "customMoveConsumeCall": "FunctionCall call, int argIndex",
    "customOwnerInvalidateCall": "FunctionCall call, int argIndex",
    "customStringViewCtor": "FunctionCall call, int argIndex",
    "customVecMutateCall": "FunctionCall call, int argIndex",
}


@dataclass(frozen=True)
class FamilyProfile:
    family: str
    stem: str
    language: str
    std: str
    oracle: str
    scope_label: str
    require_benign_reaches_fault_line: bool
    contract_hooks: tuple
    primary_contract_hook: str
    declared_slots: tuple
    contract_slots: tuple
    slot_priorities: dict
    default_priority: int
    slot_descriptions: str
    pos_axis_catalog: frozenset
    neg_axis_catalog: frozenset
    witness_prompt_guidance: str
    probe_spec: dict
    extra_probe_specs: tuple = ()
    synth_guidance: str = ""
    sanitizer_flags: tuple = ("-fsanitize=address,undefined",)
    codeql_card_addon: str = ""
    crash_kind_patterns: tuple = ()


_NPD_WITNESS_GUIDANCE = (
(
    "Write a 10–60 line C11 witness with exactly one target sink. Use argv to select a triggering path "
    "and a benign path. main prints VR_RET= and returns zero. Do not define custom #define macros. Use a "
    "fresh witness id and scenario_tag each round. Prioritize the missing W+ and W- axes named in the "
    "prompt. Positive axes: direct_unguarded dereferences a nullable local pointer directly; "
    "non_exiting_check observes null but still reaches the dereference; conditional_rebind changes the "
    "pointer only on one path; alias_or_branch carries the nullable value through an alias or branch; "
    "nonnull_lib_sink passes it to a library operation requiring a nonnull pointer. Negative axes: "
    "early_return_guard exits before the sink on null; dominating_outer_rebind replaces null with a local "
    "fallback before the sink; early_goto_guard jumps to a label after the sink; positive_branch_guard "
    "confines the sink to the nonnull branch; defensive_param_getter uses a same-file helper with its own "
    "defensive guard, preceded by an early guard in the case function. Keep the target dereference as the "
    "sole pointer dereference in the case function. Pass the raw argument into that function; avoid "
    "direct argv indexing there and avoid extra pointer dereferences. Place the outer guard at function "
    "top level without an else or nested control flow where the proof requires it."
)
)

_NPD_SYNTH_GUIDANCE = (
    "Generalize cleanly across arbitrary unseen C codebases without keeping vacuous shortcuts from compiling_q0_baseline: never treat arbitrary uncontracted extern functions, local functions lacking an actual triggering/fault return path, or arbitrary pointer arguments of general function calls (such as null-safe cleanup/free helpers) as sources or sinks."
    " Prefer GuardCondition.ensuresEq (with its first argument evaluated inside the guard and connected via DataFlow::localExprFlow) for dominating path conditions rather than ad-hoc AST-only heuristics."
)

FAMILIES = {
    "npd": FamilyProfile(
        family="npd", crash_kind_patterns=(r"^ubsan:.*null pointer", r"^asan:SEGV\b"), stem="npd", language="c", std="c11", oracle="ubsan_asan",
        scope_label="C NPD", require_benign_reaches_fault_line=True,
        contract_hooks=tuple(sorted(NPD_STANDARD_HOOKS)),
        primary_contract_hook="customNullableReturn",
        declared_slots=("std_nullable_return", "local_nullable_return",
                        "contract_nullable_return", "contract_nullable_output"),
        contract_slots=("contract_nullable_return", "contract_nullable_output"),
        slot_priorities={"contract_nullable_return": 1, "contract_nullable_output": 2,
                         "std_nullable_return": 3, "local_nullable_return": 4},
        default_priority=9,
        slot_descriptions=(
            "Slot meanings: std_nullable_return is a standard nullable return; "
            "local_nullable_return is a local nullable return; contract_nullable_return "
            "and contract_nullable_output are declared contract sources. "
        ),
        pos_axis_catalog=frozenset({"direct_unguarded", "non_exiting_check",
                                    "conditional_rebind", "alias_or_branch", "nonnull_lib_sink"}),
        neg_axis_catalog=frozenset({"early_return_guard", "dominating_outer_rebind",
                                    "early_goto_guard", "positive_branch_guard",
                                    "defensive_param_getter"}),
        witness_prompt_guidance=_NPD_WITNESS_GUIDANCE,
        probe_spec={
            "source": "\n".join([
                "struct vr_probe_obj { int v; };",
                "extern struct vr_probe_obj *vr_probe_alloc(void);",
                "int vr_probe_entry(void) {",
                "  struct vr_probe_obj *p = vr_probe_alloc();",
                "  return p->v;",
                "}",
                "/* independent contract probe */",
                "/* no function body for vr_probe_alloc */",
                "/* fixed target operation above */",
                "/* end */",
            ]) + "\n",
            "entry_fn": "vr_probe_entry", "sink_text": "p->v", "sink_line": 5,
            "overlay_hook": "customNullableReturn",
            "overlay_body": 'call.getTarget().hasName("vr_probe_alloc")',
        },
        synth_guidance=_NPD_SYNTH_GUIDANCE,
    ),
    "uaf_df": FamilyProfile(
        family="uaf_df", crash_kind_patterns=(r"^asan:heap-use-after-free\b", r"^asan:(?:attempting-)?double-free\b", r"^asan:bad-free\b"), stem="uafdf", language="c", std="c11", oracle="ubsan_asan",
        scope_label="C UAF/DF", require_benign_reaches_fault_line=True,
        contract_hooks=("customFreeCall", "customReallocCall"),
        primary_contract_hook="customFreeCall",
        declared_slots=("std_uaf_deref", "std_uaf_arg", "std_double_free",
                        "contract_uaf_deref", "contract_uaf_arg", "contract_double_free"),
        contract_slots=("contract_uaf_deref", "contract_uaf_arg", "contract_double_free"),
        slot_priorities={"contract_double_free": 1, "contract_uaf_deref": 2,
                         "contract_uaf_arg": 3, "std_double_free": 4,
                         "std_uaf_deref": 5, "std_uaf_arg": 6},
        default_priority=9,
        slot_descriptions=(
            "Slots std_uaf_deref, std_uaf_arg, std_double_free mark UAF dereference, "
            "UAF library-call argument, and double-free after standard free/realloc; "
            "contract_uaf_deref, contract_uaf_arg, contract_double_free mark the same "
            "outcomes after customFreeCall/customReallocCall contract releases. "
        ),
        pos_axis_catalog=frozenset({"direct_uaf_deref", "double_free_direct",
                                    "non_exiting_free_branch", "alias_uaf_or_df",
                                    "uaf_lib_call_sink", "realloc_stale_ptr"}),
        neg_axis_catalog=frozenset({"early_return_after_free", "early_goto_after_free",
                                    "null_reset_after_free", "rebind_after_free",
                                    "exclusive_branch_free"}),
        witness_prompt_guidance=(
            (
            "Write a 10–60 line C11 witness with exactly one target sink. Use argv to select a triggering path "
            "and a benign path. main prints VR_RET= and returns zero. Do not define custom #define macros. Use a "
            "fresh witness id and scenario_tag each round. Prioritize the missing W+ and W- axes named in the "
            "prompt. Positive axes: direct_uaf_deref reads through a released local pointer; double_free_direct "
            "releases it twice; non_exiting_free_branch frees on one path then reaches the sink; alias_uaf_or_df "
            "releases through an alias before use or another release; uaf_lib_call_sink passes the released "
            "pointer to a library operation; realloc_stale_ptr uses the old pointer after a successful large "
            "growth reallocation. Negative axes: early_return_after_free exits after release; "
            "early_goto_after_free jumps past the sink; null_reset_after_free clears the pointer immediately "
            "after release; rebind_after_free assigns a valid replacement before use; exclusive_branch_free keeps "
            "the release and use in mutually exclusive branches. Operate on a local pointer variable. Check "
            "allocation and reallocation failures with direct guards. Grow the heap allocation enough to expose a "
            "stale pointer under ASan. For a reset case, avoid dereferencing the cleared pointer; for a fallback "
            "object, avoid releasing nonheap storage."
        )
        ),
        probe_spec={
            "source": "\n".join([
                "struct vr_probe_obj { int v; };",
                "extern struct vr_probe_obj *vr_probe_alloc(void);",
                "extern void vr_probe_release(struct vr_probe_obj *p);",
                "int vr_probe_entry(void) {",
                "  struct vr_probe_obj *p = vr_probe_alloc();",
                "  if (!p) { return -1; }",
                "  vr_probe_release(p);",
                "  return p->v;",
                "}",
                "/* end */",
            ]) + "\n",
            "entry_fn": "vr_probe_entry", "sink_text": "p->v", "sink_line": 8,
            "overlay_hook": "customFreeCall",
            "overlay_body": 'call.getTarget().hasName("vr_probe_release") and argIndex = 0',
        },
        extra_probe_specs=(
            {
                "source": "\n".join([
                    "struct vr_probe_obj { int v; };",
                    "extern struct vr_probe_obj *vr_probe_alloc(void);",
                    "extern struct vr_probe_obj *vr_probe_realloc(struct vr_probe_obj *p, unsigned long bytes);",
                    "int vr_probe_entry(void) {",
                    "  struct vr_probe_obj *p = vr_probe_alloc();",
                    "  if (!p) { return -1; }",
                    "  struct vr_probe_obj *q = vr_probe_realloc(p, 4096);",
                    "  if (!q) { return -1; }",
                    "  return p->v;",
                    "}",
                ]) + "\n",
                "entry_fn": "vr_probe_entry",
                "sink_text": "p->v",
                "sink_line": 9,
                "overlay_hook": "customReallocCall",
                "overlay_body": "call.getTarget().hasName(\"vr_probe_realloc\") and ptrIndex = 0",
                "probe_mode": "add",
            },
        ),
        synth_guidance=(
            (
            "Generalize cleanly across unseen C repositories. "
            "Restrict BasicBlock reachability predicates to functions containing a candidate release call; never compute whole-database reachability closures. "
            "In site(Expr source, Expr sink, string slot), both source and sink must be Expr, never Variable. "
            "Reference customFreeCall and customReallocCall."
        )
        ),
    ),
    "oob": FamilyProfile(
        family="oob", crash_kind_patterns=(r"^asan:(?:stack|heap|global)-buffer-(?:overflow|underflow)\b", r"^asan:negative-size-param\b", r"^ubsan:index .* out of bounds"), stem="oob", language="c", std="c11", oracle="ubsan_asan",
        scope_label="C OOB", require_benign_reaches_fault_line=True,
        contract_hooks=("customAllocCall", "customBoundedCopyCall",
                        "customAllocWriteSink", "customFixedBufWriteCall"),
        primary_contract_hook="customFixedBufWriteCall",
        declared_slots=("std_oob_index", "std_neg_index", "std_oob_copy",
                        "contract_oob_copy", "contract_oob_write", "contract_alloc_oob"),
        contract_slots=("contract_oob_copy", "contract_oob_write", "contract_alloc_oob"),
        slot_priorities={"contract_oob_write": 1, "contract_oob_copy": 2,
                         "contract_alloc_oob": 3, "std_oob_copy": 4,
                         "std_oob_index": 5, "std_neg_index": 6},
        default_priority=9,
        slot_descriptions=(
            "std_oob_index is a forward out-of-range array index; std_neg_index is "
            "a signed negative index; std_oob_copy is an oversized standard library "
            "write or copy. contract_oob_copy, contract_oob_write, and "
            "contract_alloc_oob cover bounded-copy, fixed-buffer/write-sink, and "
            "allocator contract violations. In site(Expr source, Expr sink, string slot), "
            "source must be an Expr such as an index expression, length argument, "
            "or allocation call, never a Variable. "
        ),
        pos_axis_catalog=frozenset({"direct_oob_index", "off_by_one_index",
                                    "negative_index_oob", "oob_lib_copy_sink",
                                    "non_exiting_bounds_check", "neg_size_arg_copy",
                                    "const_oob_index"}),
        neg_axis_catalog=frozenset({"early_return_bounds_guard",
                                    "early_goto_bounds_guard", "positive_range_branch",
                                    "clamp_bound", "bounded_loop_index",
                                    "const_in_bounds_index", "const_pos_unknown_copy"}),
        witness_prompt_guidance=(
            (
            "Write a 10–60 line C11 witness with exactly one target sink. Use argv to select a triggering path "
            "and a benign path. main prints VR_RET= and returns zero. Do not define custom #define macros. Use a "
            "fresh witness id and scenario_tag each round. Prioritize the missing W+ and W- axes named in the "
            "prompt. Positive axes: direct_oob_index indexes outside a local fixed-capacity primitive array; "
            "const_oob_index uses a known invalid constant index; negative_index_oob uses a negative signed "
            "index; off_by_one_index reaches the capacity boundary; non_exiting_bounds_check checks a bound "
            "without stopping access; oob_lib_copy_sink copies beyond the destination; neg_size_arg_copy passes a "
            "negative signed length that becomes an excessive copy size. Negative axes: bounded_loop_index keeps "
            "every loop index within capacity; clamp_bound limits an index before use; const_in_bounds_index uses "
            "a known valid constant; const_pos_unknown_copy keeps a positive copy length within the destination; "
            "early_goto_bounds_guard skips the sink; early_return_bounds_guard exits before it; "
            "positive_range_branch encloses the sink only in the valid range. Use a native fixed-size local stack "
            "array. Keep the target array access or copy operation singular and make the benign path reach its "
            "intended safe operation."
        )
        ),
        probe_spec={
            "source": "\n".join([
                "extern void vr_probe_write(void *dst, unsigned long n);",
                "int vr_probe_entry(unsigned long n) {",
                "  char buf[8] = {0};",
                "  vr_probe_write(buf, n);",
                "  return (int)buf[0];",
                "}",
                "/* independent contract probe */",
                "/* fixed-size buffer write */",
                "/* no guard on n */",
                "/* end */",
            ]) + "\n",
            "entry_fn": "vr_probe_entry", "sink_text": "vr_probe_write(buf, n)", "sink_line": 4,
            "overlay_hook": "customFixedBufWriteCall",
            "overlay_body": 'call.getTarget().hasName("vr_probe_write") and dstIndex = 0 and lenIndex = 1',
        },
        synth_guidance=(
            (
            "Generalize cleanly across unseen C repositories. "
            "Restrict CFG, dominance, DataFlow::localExprFlow, and GuardCondition helpers to candidate array subscripts and copy/write length expressions; never form whole-database reachability closures or unbounded Cartesian products. "
            "In site(Expr source, Expr sink, string slot), both source and sink must be Expr, never Variable. "
            "Reference customAllocCall, customBoundedCopyCall, customAllocWriteSink, and customFixedBufWriteCall."
        )
        ),
    ),
    "uninit_ptr": FamilyProfile(
        family="uninit_ptr", crash_kind_patterns=(r"^asan:SEGV\b", r"^asan:bad-free\b", r"^asan:attempting-free-on-address", r"^asan:unknown-crash\b", r"^ubsan:.*null pointer", r"^ubsan:.*misaligned address"), stem="uninitptr", language="c", std="c11",
        oracle="ubsan_asan", scope_label="C Uninit-Ptr",
        require_benign_reaches_fault_line=True,
        contract_hooks=("customFreeCall", "customReallocCall"),
        primary_contract_hook="customFreeCall",
        declared_slots=("std_uninit_deref", "std_uninit_free",
                        "std_uninit_arg", "contract_uninit_free"),
        contract_slots=("contract_uninit_free",),
        slot_priorities={"contract_uninit_free": 1, "std_uninit_free": 2,
                         "std_uninit_deref": 3, "std_uninit_arg": 4},
        default_priority=9,
        slot_descriptions=(
            "std_uninit_deref covers uninitialized pointer ->, *p and p[i]; "
            "std_uninit_free covers free/realloc of an uninitialized pointer; "
            "std_uninit_arg covers uninitialized pointer arguments to strlen, "
            "memcpy, memmove, memset, strcpy, strncpy, strcmp, strncmp and "
            "memcmp; contract_uninit_free covers customFreeCall or "
            "customReallocCall. In site(Expr source, Expr sink, string slot), "
            "source must be an Expr such as the sink's VariableAccess or "
            "FieldAccess, never Variable or VariableDeclarationEntry; sink "
            "must be a dereference or call Expr. "
        ),
        pos_axis_catalog=frozenset({"conditional_uninit_deref",
                                    "uninit_ptr_free", "uninit_ptr_lib_arg",
                                    "non_exiting_uninit_branch",
                                    "uninit_struct_ptr_field"}),
        neg_axis_catalog=frozenset({"early_return_uninit_branch",
                                    "early_goto_uninit_branch",
                                    "both_branches_init",
                                    "out_param_helper_init",
                                    "init_to_null_and_guard",
                                    "assigned_copy_in_branch"}),
        witness_prompt_guidance=(
            (
            "Write a 10–60 line C11 witness with exactly one target sink. Use argv to select a triggering path "
            "and a benign path. main prints VR_RET= and returns zero. Do not define custom #define macros. Use a "
            "fresh witness id and scenario_tag each round. Prioritize the missing W+ and W- axes named in the "
            "prompt. Positive axes: conditional_uninit_deref reads an uninitialized local pointer on one path; "
            "non_exiting_uninit_branch detects missing initialization but continues; uninit_ptr_free releases the "
            "uninitialized value; uninit_ptr_lib_arg passes it to a library operation; uninit_struct_ptr_field "
            "reads a pointer field left uninitialized in a local struct. Negative axes: assigned_copy_in_branch "
            "copies a valid pointer on the relevant branch; both_branches_init initializes on both arms; "
            "early_goto_uninit_branch skips the sink; early_return_uninit_branch exits before it; "
            "init_to_null_and_guard initializes to null and guards use; out_param_helper_init fills the pointer "
            "through a helper before use. Keep the target variable genuinely uninitialized in positive cases and "
            "use a local pointer or local struct pointer field. Make the benign path initialize the value before "
            "its target operation."
        )
        ),
        probe_spec={
            "source": "\n".join([
                "struct vr_probe_obj { int v; };",
                "extern void vr_probe_free(struct vr_probe_obj *p);",
                "int vr_probe_entry(int flag) {",
                "  struct vr_probe_obj *p;",
                "  (void)flag;",
                "  vr_probe_free(p);",
                "  return 0;",
                "}",
                "/* independent custom free probe */",
                "/* end */",
            ]) + "\n",
            "entry_fn": "vr_probe_entry", "sink_text": "vr_probe_free(p)",
            "sink_line": 6, "overlay_hook": "customFreeCall",
            "overlay_body": 'call.getTarget().hasName("vr_probe_free") and argIndex = 0',
        },
        extra_probe_specs=(
            {
                "source": "\n".join([
                    "struct vr_probe_obj { int v; };",
                    "extern void *vr_probe_realloc(struct vr_probe_obj *p, unsigned long bytes);",
                    "int vr_probe_entry(void) {",
                    "  struct vr_probe_obj *p;",
                    "  void *q = vr_probe_realloc(p, 16);",
                    "  return q != 0;",
                    "}",
                ]) + "\n",
                "entry_fn": "vr_probe_entry",
                "sink_text": "vr_probe_realloc(p, 16)",
                "sink_line": 5,
                "overlay_hook": "customReallocCall",
                "overlay_body": "call.getTarget().hasName(\"vr_probe_realloc\") and ptrIndex = 0",
                "probe_mode": "add",
            },
        ),
        synth_guidance=(
            (
            "Generalize cleanly across unseen C repositories. "
            "Restrict BasicBlock reachability to functions containing a candidate uninitialized local pointer or struct variable; never compute whole-database reachability closures. "
            "In site(Expr source, Expr sink, string slot), both source and sink must be Expr, never Variable or VariableDeclarationEntry. "
            "Reference customFreeCall and customReallocCall."
        )
        ),
        sanitizer_flags=("-ftrivial-auto-var-init=pattern",
                         "-fno-optimize-sibling-calls",
                         "-fsanitize=address,undefined"),
    ),
    "fmtstr": FamilyProfile(
        family="fmtstr", crash_kind_patterns=(r"^asan:SEGV\b", r"^asan:(?:stack|heap|global)-buffer-overflow\b", r"^asan:unknown-crash\b"), stem="fmtstr", language="c", std="c11",
        oracle="ubsan_asan", scope_label="C Format String",
        require_benign_reaches_fault_line=True,
        contract_hooks=("customFormatCall", "customFormatWrapperParam",
                        "customSafeFormatTransform"),
        primary_contract_hook="customFormatCall",
        declared_slots=("std_fmt_printf", "std_fmt_buffer", "contract_fmt_call"),
        contract_slots=("contract_fmt_call",),
        slot_priorities={"contract_fmt_call": 1, "std_fmt_buffer": 2,
                         "std_fmt_printf": 3},
        default_priority=9,
        slot_descriptions=(
            "std_fmt_printf covers printf/fprintf/vprintf/vfprintf with a "
            "nonconstant format; std_fmt_buffer covers snprintf/sprintf/"
            "vsnprintf/vsprintf with a nonconstant format; contract_fmt_call "
            "covers customFormatCall(call, fmtIndex) with a nonconstant format. "
            "In site(Expr source, Expr sink, string slot), source is the format "
            "argument or its local source Expr, never a Variable; sink is the "
            "formatting FunctionCall. "
        ),
        pos_axis_catalog=frozenset({"direct_printf_var", "direct_snprintf_var",
                                    "local_copy_fmt", "non_exiting_percent_check",
                                    "conditional_tainted_fmt"}),
        neg_axis_catalog=frozenset({"early_return_percent_guard",
                                    "early_goto_percent_guard",
                                    "positive_safe_fmt_branch",
                                    "literal_fmt_fallback_rebind",
                                    "const_format_literal"}),
        witness_prompt_guidance=(
            (
            "Write a 10–60 line C11 witness with exactly one target sink. Use argv to select a triggering path "
            "and a benign path. main prints VR_RET= and returns zero. Do not define custom #define macros. Use a "
            "fresh witness id and scenario_tag each round. Prioritize the missing W+ and W- axes named in the "
            "prompt. Positive axes: direct_printf_var supplies a variable format to a printing function; "
            "direct_snprintf_var supplies one to a bounded printing function; conditional_tainted_fmt selects "
            "tainted format text on one path; local_copy_fmt copies attacker-controlled text into a local format "
            "buffer; non_exiting_percent_check notices a dangerous format token but still calls the sink. "
            "Negative axes: const_format_literal uses a literal format; early_goto_percent_guard jumps past the "
            "call for dangerous text; early_return_percent_guard exits before it; literal_fmt_fallback_rebind "
            "replaces unsafe text with a literal; positive_safe_fmt_branch invokes the sink only on a safe "
            "branch. Use multiple format specifiers in the trigger so the sanitizer path produces a real failure; "
            "preserve a benign format path and one target formatting call."
        )
        ),
        probe_spec={
            "source": "\n".join([
                "extern int vr_probe_log(int level, const char *fmt, ...);",
                "int vr_probe_entry(const char *msg) {",
                "  return vr_probe_log(1, msg);",
                "}",
                "/* independent custom format probe */",
                "/* no guard on msg */",
                "/* target call above */",
                "/* contract supplied by overlay */",
                "/* end */",
            ]) + "\n",
            "entry_fn": "vr_probe_entry", "sink_text": "vr_probe_log(1, msg)",
            "sink_line": 3, "overlay_hook": "customFormatCall",
            "overlay_body": 'call.getTarget().hasName("vr_probe_log") and fmtIndex = 1',
        },
        synth_guidance=(
            (
            "Generalize cleanly across unseen C repositories. "
            "Limit CFG, dominance, GuardCondition, and DataFlow::localExprFlow to candidate formatting calls and their format arguments; never form whole-database reachability closures or unbounded Cartesian products. "
            "In site(Expr source, Expr sink, string slot), both source and sink must be Expr, never Variable. "
            "Reference customFormatCall, customFormatWrapperParam, and customSafeFormatTransform."
        )
        ),
        sanitizer_flags=("-fno-optimize-sibling-calls",
                         "-fsanitize=address,undefined"),
    ),
    "dbz": FamilyProfile(
        family="dbz", crash_kind_patterns=(r"^ubsan:division by zero\b",), stem="dbz", language="c", std="c11", oracle="ubsan_asan",
        scope_label="C DBZ", require_benign_reaches_fault_line=True,
        contract_hooks=(), primary_contract_hook=None,
        declared_slots=("std_div_zero", "std_rem_zero"), contract_slots=(),
        slot_priorities={"std_div_zero": 1, "std_rem_zero": 2},
        default_priority=9,
        slot_descriptions=(
            "std_div_zero covers integer / and /=; std_rem_zero covers integer % "
            "and %=. In site(Expr source, Expr sink, string slot), source must "
            "be the divisor Expr (getRightOperand() or getRValue()), never a "
            "Variable; sink must be the division or remainder Expr itself. "
        ),
        pos_axis_catalog=frozenset({"direct_div_zero", "direct_rem_zero",
                                    "assign_div_rem_zero", "non_exiting_zero_check",
                                    "expr_divisor_zero"}),
        neg_axis_catalog=frozenset({"early_return_zero_guard",
                                    "early_goto_zero_guard",
                                    "positive_nonzero_branch",
                                    "clamp_or_default_divisor",
                                    "short_circuit_zero_guard"}),
        witness_prompt_guidance=(
            (
            "Write a 10–60 line C11 witness with exactly one target sink. Use argv to select a triggering path "
            "and a benign path. main prints VR_RET= and returns zero. Do not define custom #define macros. Use a "
            "fresh witness id and scenario_tag each round. Prioritize the missing W+ and W- axes named in the "
            "prompt. Positive axes: direct_div_zero divides by zero; direct_rem_zero computes a remainder by "
            "zero; assign_div_rem_zero assigns the result of division or remainder; expr_divisor_zero makes a "
            "divisor expression evaluate to zero; non_exiting_zero_check checks zero but still reaches the "
            "operation. Negative axes: clamp_or_default_divisor substitutes a nonzero value; "
            "early_goto_zero_guard jumps beyond the sink; early_return_zero_guard exits before it; "
            "positive_nonzero_branch encloses the sink only when the divisor is nonzero; short_circuit_zero_guard "
            "prevents evaluation of the dangerous expression. Use a small positive numerator and avoid the signed "
            "minimum divided by negative one case. Keep one target arithmetic operation and a benign nonzero "
            "divisor path."
        )
        ),
        probe_spec=None,
        synth_guidance=(
            (
            "Generalize cleanly across unseen C repositories. "
            "Restrict CFG, dominance, GuardCondition, and DataFlow::localExprFlow to candidate integer division or remainder expressions and their divisor operands; never compute whole-database reachability closures or unbounded Cartesian products. "
            "In site(Expr source, Expr sink, string slot), both source and sink must be Expr, never Variable. "
            "generic_dbz_contract.qll has only import cpp and no predicates."
        )
        ),
    ),
    "alloc_ovf": FamilyProfile(
        family="alloc_ovf", crash_kind_patterns=(r"^ubsan:(?:unsigned|signed) integer overflow\b",), stem="allocovf", language="c", std="c11",
        oracle="ubsan_asan", scope_label="C Alloc-Ovf",
        require_benign_reaches_fault_line=True,
        contract_hooks=("customAllocCall","customSafeAllocCall"),
        primary_contract_hook="customAllocCall",
        declared_slots=("std_alloc_mul_ovf","std_alloc_add_ovf",
                        "std_alloc_narrow_ovf","contract_alloc_ovf"),
        contract_slots=("contract_alloc_ovf",),
        slot_priorities={"contract_alloc_ovf":1,"std_alloc_mul_ovf":2,
                         "std_alloc_add_ovf":3,"std_alloc_narrow_ovf":4},
        default_priority=9,
        slot_descriptions=(
            "std_alloc_mul_ovf is multiplication overflow in a standard malloc or "
            "realloc size; std_alloc_add_ovf is addition overflow in a standard "
            "malloc or realloc size; std_alloc_narrow_ovf is unsigned arithmetic "
            "wrap at 32-bit width or narrower before a standard allocation; "
            "contract_alloc_ovf is size arithmetic overflow in a custom allocator "
            "satisfying customAllocCall but not customSafeAllocCall. In "
            "site(Expr source, Expr sink, string slot), source must be an Expr "
            "such as a size operand or size expression, never a Variable; sink "
            "must be an allocation call or its size argument expression. "
        ),
        pos_axis_catalog=frozenset({"mul_size_overflow","add_size_overflow",
                                    "non_exiting_ovf_check","narrow_type_trunc_alloc",
                                    "realloc_size_overflow"}),
        neg_axis_catalog=frozenset({"early_return_ovf_guard","early_goto_ovf_guard",
                                    "positive_bound_branch","clamp_size_before_alloc",
                                    "builtin_overflow_check", "unit_factor_mul"}),
        witness_prompt_guidance=(
            (
            "Write a 10–60 line C11 witness with exactly one target sink. Use argv to select a triggering path "
            "and a benign path. main prints VR_RET= and returns zero. Do not define custom #define macros. Use a "
            "fresh witness id and scenario_tag each round. Prioritize the missing W+ and W- axes named in the "
            "prompt. Positive axes: add_size_overflow overflows an addition used for allocation size; "
            "mul_size_overflow overflows a product used for allocation size; narrow_type_trunc_alloc truncates a "
            "wide size before allocation; non_exiting_ovf_check notices overflow but continues; "
            "realloc_size_overflow overflows the size passed to reallocation. Negative axes: "
            "builtin_overflow_check uses a compiler overflow result to block allocation; clamp_size_before_alloc "
            "bounds the size first; early_goto_ovf_guard jumps around the call; early_return_ovf_guard exits "
            "before it; positive_bound_branch places the allocation only inside a branch whose upper bound proves "
            "the arithmetic safe; unit_factor_mul uses a multiplication factor that cannot overflow. Parse a "
            "64-bit unsigned trigger value with strtoull. For positive cases put the overflowing arithmetic "
            "directly in the allocation-call argument, rather than hiding it in a temporary. For "
            "positive_bound_branch use a positive upper-bound condition, keep the allocation and cleanup inside "
            "that branch, and give the out-of-range path a direct exit."
        )
        ),
        probe_spec={
            "source":"\n".join([
                "extern void *vr_probe_alloc(unsigned long bytes);",
                "int vr_probe_entry(unsigned long n) {",
                "  void *p = vr_probe_alloc(n * 16);",
                "  return p != 0;",
                "}",
                "/* independent custom allocator probe */",
                "/* no guard on n */",
                "/* target call above */",
                "/* contract supplied by overlay */",
                "/* end */",
            ])+"\n",
            "entry_fn":"vr_probe_entry","sink_text":"vr_probe_alloc(n * 16)",
            "sink_line":3,"overlay_hook":"customAllocCall",
            "overlay_body":'call.getTarget().hasName("vr_probe_alloc") and sizeIndex = 0',
        },
        extra_probe_specs=(
            {
                "source": "\n".join([
                    "extern void *vr_probe_safe_alloc(unsigned long bytes);",
                    "int vr_probe_entry(unsigned long n) {",
                    "  void *p = vr_probe_safe_alloc(n * 16);",
                    "  return p != 0;",
                    "}",
                ]) + "\n",
                "entry_fn": "vr_probe_entry",
                "sink_text": "vr_probe_safe_alloc(n * 16)",
                "sink_line": 3,
                "overlay_hook": "customSafeAllocCall",
                "overlay_body": "call.getTarget().hasName(\"vr_probe_safe_alloc\")",
                "base_overlay_hooks": {
                    "customAllocCall": "call.getTarget().hasName(\"vr_probe_safe_alloc\") and sizeIndex = 0",
                },
                "probe_mode": "suppress",
            },
        ),
        synth_guidance=(
            (
            "Generalize cleanly across unseen C repositories. "
            "Restrict CFG, dominance, GuardCondition, and DataFlow::localExprFlow to candidate allocation calls (malloc arg 0, realloc arg 1, customAllocCall) and their size arithmetic arguments; never form whole-database reachability closures or unbounded Cartesian products. "
            "In site(Expr source, Expr sink, string slot), both source and sink must be Expr, never Variable. "
            "Reference customAllocCall and customSafeAllocCall."
        )
        ),
        codeql_card_addon=(
            "In CodeQL 2.27.2 C/C++, unwrap implicit conversions with .getUnconverted() "
            "when matching IfStmt.getCondition(), RelationalOperation operands, or DivExpr/SubExpr "
            "operands. Expr.getValue() returns a string; QL int is 32-bit signed and has no "
            ".toFloat() method, so use e.getValue().toFloat() for 64-bit unsigned constants such as "
            "SIZE_MAX where .toInt() fails. IRGuards::GuardCondition has no .getExpr(); inspect "
            "IfStmt.getCondition().getUnconverted() directly as RelationalOperation (LTExpr, LEExpr, "
            "GTExpr, GEExpr). QL variables must start with a lowercase letter, scientific notation "
            "literals like 1e19 are invalid, and every variable referenced in a predicate must be "
            "bound in all or-branches."
        ),
        sanitizer_flags=("-fno-sanitize-recover=unsigned-integer-overflow",
                         "-fsanitize=address,undefined,unsigned-integer-overflow"),
    ),
    "cpp_uam": FamilyProfile(
        family="cpp_uam", crash_kind_patterns=(r"^ubsan:.*null pointer", r"^asan:SEGV\b"), stem="cppuam", language="c++", std="c++17", oracle="ubsan_asan",
        scope_label="C++17 unique_ptr Use-After-Move", require_benign_reaches_fault_line=True,
        contract_hooks=("customMoveConsumeCall",), primary_contract_hook="customMoveConsumeCall",
        declared_slots=("std_move_transfer", "by_value_move_call", "contract_move_consume"),
        contract_slots=("contract_move_consume",),
        slot_priorities={"contract_move_consume": 1, "by_value_move_call": 2, "std_move_transfer": 3},
        default_priority=9,
        slot_descriptions=("std_move_transfer: std::move construction or assignment transfers ownership; "
                           "by_value_move_call: std::move passed to a by-value unique_ptr parameter; "
                           "contract_move_consume: ownership-consuming call declared by customMoveConsumeCall. "),
        pos_axis_catalog=frozenset({"direct_uam_move_assign", "uam_by_value_call",
                                    "conditional_move_unguarded", "non_exiting_null_check",
                                    "raw_get_after_move"}),
        neg_axis_catalog=frozenset({"early_return_guard", "positive_branch_guard",
                                    "reinit_reset_guard", "exclusive_else_branch"}),
        witness_prompt_guidance=(
            (
            "Write a 10–60 line C++17 witness with exactly one target sink. Use argv to select a triggering path "
            "and a benign path. main prints VR_RET= and returns zero. Do not define custom #define macros. Use a "
            "fresh witness id and scenario_tag each round. Prioritize the missing W+ and W- axes named in the "
            "prompt. Positive axes: direct_uam_move_assign uses a moved-from owner directly; "
            "conditional_move_unguarded moves on one path then reaches use; non_exiting_null_check observes the "
            "empty owner without stopping use; raw_get_after_move takes a raw pointer after moving ownership; "
            "uam_by_value_call passes the moved-from owner to a consuming call. Negative axes: early_return_guard "
            "exits before use when ownership is absent; exclusive_else_branch separates move and use into "
            "opposite branches; positive_branch_guard uses the owner only in a present-owner branch; "
            "reinit_reset_guard restores a valid owner before use. Distinguish rebinding to a nonnull newly owned "
            "object from a no-argument reset that leaves the owner empty. Keep one target ownership-sensitive "
            "operation."
        )),
        codeql_card_addon=(
            "std::move is a FunctionCall whose target hasQualifiedName(\"std\", \"move\"). "
            "unique_ptr operator-> and operator* are MemberFunction calls; get, reset, "
            "operator=, and operator bool are MemberFunction calls with receiver "
            "getQualifier(). PointerFieldAccess.getQualifier() for smart_ptr->x is an "
            "operator-> FunctionCall. A by-value unique_ptr Parameter has "
            "getType().getUnderlyingType() cast to Class with "
            "hasQualifiedName(\"std\", \"unique_ptr\"). "
            "std::unique_ptr reassignment is a MemberFunction operator= call; inspect "
            "getQualifier(), getNumberOfArguments(), and getArgument(int)."),
        synth_guidance=("Generalize cleanly across arbitrary unseen C++17 codebases without keeping vacuous shortcuts from compiling_q0_baseline: never treat arbitrary uncontracted extern functions, local functions lacking an actual triggering/fault path, or arbitrary arguments of general function calls as sources or sinks."),
        probe_spec={
            "source": "#include <memory>\nstruct vr_probe_obj { int v; };\n"
                      "extern void vr_probe_consume(std::unique_ptr<vr_probe_obj>& p);\n"
                      "int vr_probe_entry(void) {\n"
                      "  auto p = std::make_unique<vr_probe_obj>(vr_probe_obj{1});\n"
                      "  vr_probe_consume(p);\n  return p->v;\n}\n",
            "entry_fn": "vr_probe_entry", "sink_text": "p->v", "sink_line": 7,
            "overlay_hook": "customMoveConsumeCall",
            "overlay_body": 'call.getTarget().hasName("vr_probe_consume") and argIndex = 0',
        },
    ),
    "cpp_ptr_uaf": FamilyProfile(
        family="cpp_ptr_uaf", crash_kind_patterns=(r"^asan:heap-use-after-free\b",), stem="cppptruaf", language="c++", std="c++17",
        oracle="ubsan_asan", scope_label="C++17 unique_ptr::get() Raw-Pointer Escape Use-After-Free",
        require_benign_reaches_fault_line=True,
        contract_hooks=("customOwnerInvalidateCall",),
        primary_contract_hook="customOwnerInvalidateCall",
        declared_slots=("owner_reset_or_reassign", "owner_by_value_move", "contract_owner_invalidate"),
        contract_slots=("contract_owner_invalidate",),
        slot_priorities={"contract_owner_invalidate": 1, "owner_by_value_move": 2,
                         "owner_reset_or_reassign": 3}, default_priority=9,
        slot_descriptions=(
            "owner_reset_or_reassign: unique_ptr::reset() or operator= destroys the owned "
            "object while an escaped raw pointer from get() remains live (excluding release()); "
            "owner_by_value_move: std::move(owner) passed to a by-value unique_ptr "
            "parameter that destroys the owned object on return; "
            "contract_owner_invalidate: ownership-invalidating call declared by "
            "customOwnerInvalidateCall. "),
        pos_axis_catalog=frozenset({"reset_after_get", "reassign_after_get",
                                    "by_value_move_after_get", "conditional_reset_unguarded"}),
        neg_axis_catalog=frozenset({"early_return_guard", "rebind_raw_guard",
                                    "release_ownership_guard", "exclusive_else_branch"}),
        witness_prompt_guidance=(
            (
            "Write a 10–60 line C++17 witness with exactly one target sink. Use argv to select a triggering path "
            "and a benign path. main prints VR_RET= and returns zero. Do not define custom #define macros. Use a "
            "fresh witness id and scenario_tag each round. Prioritize the missing W+ and W- axes named in the "
            "prompt. Positive axes: reset_after_get captures a raw pointer then frees its owner; "
            "reassign_after_get replaces the owner and invalidates the captured pointer; "
            "conditional_reset_unguarded resets on one path before raw use; by_value_move_after_get transfers "
            "ownership through a by-value call that destroys the old owner before raw use. Negative axes: "
            "early_return_guard exits after invalidation and before raw use; exclusive_else_branch puts "
            "invalidation and use on opposite branches; rebind_raw_guard refreshes the raw pointer after owner "
            "change; release_ownership_guard releases ownership without freeing the pointee and keeps the raw "
            "pointer valid. Do not treat a same-scope move that retains the heap object as a free. Avoid extra "
            "operator calls that would obscure the one target raw-pointer sink."
        )),
        codeql_card_addon=(
            "EQExpr and NEExpr use getLeftOperand()/getRightOperand(), not "
            "getLeft()/getRight(). Use NullLiteral, not NullPointerLiteral. "
            "raw->v is PointerFieldAccess with VariableAccess qualifier; *raw is "
            "PointerDereferenceExpr. owner.get(), reset(), release(), and operator= "
            "are MemberFunction calls with receiver getQualifier(). "
            "std::move targets hasQualifiedName(\"std\", \"move\"). "
            "A by-value unique_ptr Parameter has getType().getUnderlyingType() "
            "cast to Class with hasQualifiedName(\"std\", \"unique_ptr\"). "
            "Expr extends ControlFlowNode directly: use e.getBasicBlock() and "
            "bb.getNode(i) = e; no ControlFlowNode.getAst() or "
            "Expr.getAControlFlowNode()."),
        synth_guidance=("Generalize cleanly across arbitrary unseen C++17 codebases without keeping vacuous shortcuts from compiling_q0_baseline: never treat arbitrary uncontracted extern functions, local functions lacking an actual triggering/fault path, or arbitrary arguments of general function calls as sources or sinks."),
        probe_spec={
            "source": "#include <memory>\n"
                      "struct vr_probe_obj { int v; };\n"
                      "extern void vr_probe_destroy(std::unique_ptr<vr_probe_obj>& p);\n"
                      "int vr_probe_entry(void) {\n"
                      "  auto p = std::make_unique<vr_probe_obj>(vr_probe_obj{1});\n"
                      "  auto *raw = p.get();\n"
                      "  vr_probe_destroy(p);\n"
                      "  return raw->v;\n"
                      "}\n",
            "entry_fn":"vr_probe_entry", "sink_text":"raw->v", "sink_line":8,
            "overlay_hook":"customOwnerInvalidateCall",
            "overlay_body":'call.getTarget().hasName("vr_probe_destroy") and argIndex = 0',
        },
    ),
    "cpp_dangling_view": FamilyProfile(
        family="cpp_dangling_view", crash_kind_patterns=(r"^asan:heap-use-after-free\b", r"^asan:stack-use-after-(?:scope|return)\b"), stem="cppdview", language="c++", std="c++17",
        oracle="ubsan_asan", scope_label="C++17 Dangling String View and Buffer Pointer",
        require_benign_reaches_fault_line=True,
        contract_hooks=("customStringViewCtor",), primary_contract_hook="customStringViewCtor",
        declared_slots=("temp_string_view", "mutated_string_view", "contract_view_ctor"),
        contract_slots=("contract_view_ctor",),
        slot_priorities={"contract_view_ctor": 1, "temp_string_view": 2,
                         "mutated_string_view": 3},
        default_priority=9,
        slot_descriptions=(
            "temp_string_view: a view or c_str pointer from a temporary string; "
            "mutated_string_view: a view captured before string buffer mutation; "
            "contract_view_ctor: project non-owning view construction declared by "
            "customStringViewCtor. "),
        pos_axis_catalog=frozenset({"temp_return_string_view", "temp_cstr_pointer",
                                    "mutate_append_after_view", "cond_reassign_after_view"}),
        neg_axis_catalog=frozenset({"early_return_guard", "rebind_view_guard",
                                    "owning_local_string_guard", "exclusive_else_branch"}),
        witness_prompt_guidance=(
            (
            "Write a 10–60 line C++17 witness with exactly one target sink. Use argv to select a triggering path "
            "and a benign path. main prints VR_RET= and returns zero. Do not define custom #define macros. Use a "
            "fresh witness id and scenario_tag each round. Prioritize the missing W+ and W- axes named in the "
            "prompt. Positive axes: temp_cstr_pointer retains a character pointer from a temporary string; "
            "temp_return_string_view returns a view into temporary storage; cond_reassign_after_view reassigns an "
            "owning string after a view is captured; mutate_append_after_view appends to the owner and "
            "invalidates the view. Negative axes: early_return_guard exits before using an invalidated view; "
            "exclusive_else_branch separates invalidation and use; owning_local_string_guard keeps a stable "
            "owning local string alive; rebind_view_guard refreshes the view after owner mutation. Use strings of "
            "at least 48 bytes in relevant cases to bypass the usual 15-byte small-string buffer and expose "
            "dangling storage under ASan. Keep one target view read."
        )),
        codeql_card_addon=(
            (
            "For std::basic_string and std::basic_string_view use Class.hasQualifiedName(\"std\", ...) after type unwrapping. "
            "A non-constructor FunctionCall returning a by-value temporary string has a non-ReferenceType getType(); exclude conversion operators named operator%basic_string_view%. "
            "A string-to-view conversion is a FunctionCall with target name operator%basic_string_view% and receiver getQualifier(). "
            "c_str() and data() are MemberFunction calls with receiver getQualifier(). "
            "A view or pointer rebind can be a built-in Assignment or MemberFunction operator= with receiver getQualifier() and getArgument(0). "
            "OverloadedArrayExpr inherits FunctionCall and uses getQualifier(), not getBase(); raw pointer reads use ArrayExpr or PointerDereferenceExpr."
            " customStringViewCtor(call,argIndex) initializes a local project-view variable from call.getArgument(argIndex).getUnconverted(); its later read is sink."
        )),
        synth_guidance=(
            "Generalize across unseen C++17 codebases using only narrow AST and CFG "
            "relations. Do not treat arbitrary extern functions, unrelated local "
            "functions, or arbitrary call arguments as sources or sinks."),
        probe_spec={
            "source": "\n".join([
                "#include <string>",
                "#include <string_view>",
                "#include <cstddef>",
                "struct vr_probe_view { vr_probe_view(const std::string& s); char operator[](size_t i) const; };",
                "extern std::string vr_probe_make_str();",
                "int vr_probe_entry() {",
                "  vr_probe_view v(vr_probe_make_str());",
                "  return v[0];",
                "}",
            ]) + "\n",
            "entry_fn": "vr_probe_entry", "sink_text": "v[0]", "sink_line": 8,
            "overlay_hook": "customStringViewCtor",
            "overlay_body": 'call.getTarget() instanceof Constructor and call.getTarget().getDeclaringType().hasName("vr_probe_view") and argIndex = 0',
        },
    ),

    "cpp_vec_invalid": FamilyProfile(
        family="cpp_vec_invalid", crash_kind_patterns=(r"^asan:heap-use-after-free\b",), stem="cppvecinv", language="c++", std="c++17",
        oracle="ubsan_asan", scope_label="C++17 Vector Pointer and Reference Invalidation",
        require_benign_reaches_fault_line=True,
        contract_hooks=("customVecMutateCall",), primary_contract_hook="customVecMutateCall",
        declared_slots=("vec_ptr_invalidation", "vec_ref_invalidation", "contract_vec_mutate"),
        contract_slots=("contract_vec_mutate",),
        slot_priorities={"contract_vec_mutate": 1, "vec_ptr_invalidation": 2,
                         "vec_ref_invalidation": 3},
        default_priority=9,
        slot_descriptions=(
            "vec_ptr_invalidation: element pointer captured before vector growth; "
            "vec_ref_invalidation: element reference captured before vector growth; "
            "contract_vec_mutate: a project mutation declared by customVecMutateCall. "),
        pos_axis_catalog=frozenset({"push_back_after_data_ptr", "push_back_after_elem_ref",
                                    "reserve_or_resize_after_addr", "cond_mutate_unguarded"}),
        neg_axis_catalog=frozenset({"early_return_guard", "rebind_ptr_guard",
                                    "post_mutate_capture_guard", "exclusive_else_branch",
                                    "loop_local_ref_reinit"}),
        witness_prompt_guidance=(
            (
            "Write a 10–60 line C++17 witness with exactly one target sink. Use argv to select a triggering path "
            "and a benign path. main prints VR_RET= and returns zero. Do not define custom #define macros. Use a "
            "fresh witness id and scenario_tag each round. Prioritize the missing W+ and W- axes named in the "
            "prompt. Positive axes: push_back_after_elem_ref grows a vector after capturing an element reference; "
            "push_back_after_data_ptr grows it after capturing its data pointer; reserve_or_resize_after_addr "
            "changes capacity after an address is captured; cond_mutate_unguarded mutates only on one path before "
            "the captured address is used. Negative axes: early_return_guard exits before stale use; "
            "exclusive_else_branch separates growth and use; loop_local_ref_reinit recreates a local reference "
            "within each loop iteration after mutation; post_mutate_capture_guard captures the pointer only after "
            "growth; rebind_ptr_guard refreshes the pointer after capacity changes. Grow the vector enough to "
            "force a heap reallocation under ASan. Preserve a benign path that uses a current address and one "
            "target stale-address operation."
        )),
        codeql_card_addon=(
            (
            "Identify std::vector with Class.hasQualifiedName(\"std\", \"vector\") or getSimpleName() = \"vector\" after type unwrapping. "
            "Local element references have ReferenceType; Variable.getInitializer().getExpr().getUnconverted() may be OverloadedArrayExpr v[i] or MemberFunction calls front/back/at. "
            "Implicit reference reads may be ReferenceDereferenceExpr; raw pointer reads are PointerDereferenceExpr, ArrayExpr, or PointerFieldAccess. "
            "OverloadedArrayExpr inherits FunctionCall and uses getQualifier(), not getBase(). "
            "Vector mutators push_back, emplace_back, insert, resize, reserve, clear, and assign use getQualifier() as receiver. "
            "customVecMutateCall(FunctionCall call, int argIndex) receives a vector via VariableAccess (reference) or AddressOfExpr(&v) after call.getArgument(argIndex).getUnconverted()."
        )),
        synth_guidance=(
            "Generalize across unseen C++17 codebases using only narrow AST and CFG "
            "relations. Do not treat arbitrary extern functions, unrelated local "
            "functions, or arbitrary call arguments as sources or sinks."),
        probe_spec={
            "source": "\n".join([
                "#include <vector>",
                "extern void vr_probe_vec_grow(std::vector<int>& v);",
                "int vr_probe_entry() {",
                "  std::vector<int> v = {1, 2};",
                "  int *p = v.data();",
                "  vr_probe_vec_grow(v);",
                "  return *p;",
                "}",
            ]) + "\n",
            "entry_fn": "vr_probe_entry", "sink_text": "*p", "sink_line": 7,
            "overlay_hook": "customVecMutateCall",
            "overlay_body": 'call.getTarget().hasName("vr_probe_vec_grow") and argIndex = 0',
        },
    ),

}


def get_family(family):
    try:
        return FAMILIES[family]
    except (KeyError, TypeError):
        raise ValueError("unsupported_family:" + str(family)) from None


def crash_kind_matches_family(family: str, crash_kind: str | None) -> bool:
    profile=get_family(family)
    return (isinstance(crash_kind,str) and bool(crash_kind.strip())
            and any(re.search(pattern,crash_kind,re.IGNORECASE)
                    for pattern in profile.crash_kind_patterns))


def source_ext(language):
    return ".cpp" if language == "c++" else ".c"
