"""Declarative metadata for the supported analysis families."""
from dataclasses import dataclass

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
    synth_guidance: str = ""
    sanitizer_flags: tuple = ("-fsanitize=address,undefined",)
    codeql_card_addon: str = ""


_NPD_WITNESS_GUIDANCE = (
"nonnull_lib_sink (W+): #include <string.h>; before any p->len, use struct hdr out = {0}; memcpy(&out, p, sizeof(out)); return out.len; NULL trigger crashes in memcpy, benign non-NULL returns. "
"early_goto_guard (W-): if (!p) { goto done; } return p->len; done: return -1; label strictly after sink. "
"positive_branch_guard (W-): if (p) { return p->len; } return -1; target sink inside exclusive positive branch, not a conditional assignment followed by return. "
"defensive_param_getter (W-): same-file static struct hdr *unwrap_hdr(struct hdr *x) { if (!x) { return NULL; } return x; }; in case_<id> use struct hdr *a = alloc_hdr(raw); if (!a) { return -1; } struct hdr *p = unwrap_hdr(a); return p->len. "
"Target missing mechanical axes in W+ and W- shown below. "
"For early_return_guard, early_goto_guard, and dominating_outer_rebind use one braced top-level if before the target sink, no else or nested control flow; NULL trigger enters it, non-NULL benign skips it. "
"For positive_branch_guard put the target sink inside its sole positive if; NULL trigger skips it, non-NULL benign enters it. "
"For defensive_param_getter the helper has its own braced defensive if and case_<id> has one braced early-return if before calling the helper; NULL trigger enters the case guard, non-NULL benign skips it. "
"early_return_guard: if (!p) { ... return ...; } with a direct final return in the branch. "
"dominating_outer_rebind: inside case_<id>, declare struct hdr fallback = {0}; at function top level before if (!p) { p = &fallback; }, "
"or use if (!p) { static struct hdr fallback = {0}; p = &fallback; }. "
"Do not use a file-scope global fallback, an extra statement or call in the rebind if, or p = alloc_hdr(...) as a rebind. "
"Always pass const char *raw from main into case_<id>(const char *raw) and obtain struct hdr *p = alloc_hdr(raw); never pass char **argv, index argv[...] or raw[...], or perform more than one pointer dereference inside case_<id> (keep return p->len; as the sole dereference sink, since npd static proofs require len(sinks)==1). Use fresh witness id and scenario_tag values on every round."
)

_NPD_SYNTH_GUIDANCE = (
    "Generalize cleanly across arbitrary unseen C codebases without keeping vacuous shortcuts from compiling_q0_baseline: never treat arbitrary uncontracted extern functions, local functions lacking an actual triggering/fault return path, or arbitrary pointer arguments of general function calls (such as null-safe cleanup/free helpers) as sources or sinks."
    " Prefer GuardCondition.ensuresEq (with its first argument evaluated inside the guard and connected via DataFlow::localExprFlow) for dominating path conditions rather than ad-hoc AST-only heuristics."
)

FAMILIES = {
    "npd": FamilyProfile(
        family="npd", stem="npd", language="c", std="c11", oracle="ubsan_asan",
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
        family="uaf_df", stem="uafdf", language="c", std="c11", oracle="ubsan_asan",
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
            "Generate 10-60 line C11 witnesses for missing W+/W- axes. Check every "
            "malloc/realloc (including inside rebind branches) with a braced guard "
            "if (!p) { return -1; }; make the trigger enter the release branch and the benign path "
            "reach the original sink. For early_return_after_free, exit directly after "
            "free; for early_goto_after_free, null_reset_after_free, and rebind_after_free, "
            "put no logging or other function call between release and goto, p=NULL, "
            "or rebind. For null_reset_after_free, read int v = p->v; before the if, then use a braced if without else: "
            "if (drop) { free(p); p = NULL; } (with p = NULL as the final statement inside the if) "
            "followed outside the if by only free(p); return v; (no else arm, no nested if inside the release branch, and no dereference of p after the if). "
            "Prefer heap rebind: if (drop) { free(p); p = malloc(sizeof(*p)); "
            "if (!p) { return -1; } p->v = 7; } int v = p->v; free(p); return v; "
            "or if (grow) { struct item *q = realloc(p, 4096); if (!q) { return -1; } "
            "p = q; } int v = p->v; free(p); return v; never dereference q before p=q. "
            "Do not rebind through a custom allocation wrapper. If using a local or "
            "static fallback p=&fallback, never free(p) later, even conditionally. "
            "For exclusive_branch_free use if (drop) { free(p); } else "
            "{ v = p->v; free(p); }. For double_free_direct use "
            "if (flag) { free(p); } free(p); or two frees inside one branch. "
            "For realloc_stale_ptr grow substantially, e.g. 4096 bytes, to expose "
            "a stale pointer under ASan. Operate directly on a local pointer variable "
            "(e.g., struct item *p = malloc(...); free(p); and local alias struct item *q = p;), "
            "not a struct-member pointer such as free(a.ctx). Do not assign p = NULL "
            "after the final cleanup free(p) on the surviving path. Use fresh witness id "
            "and scenario_tag values on every round; never reuse identifiers listed in prior_outcomes."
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
        family="oob", stem="oob", language="c", std="c11", oracle="ubsan_asan",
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
            "Generate 10-60 line C11 witnesses for missing W+/W- axes. "
            "For indexed-buffer axes (all axes except the pointer-parameter copy axes neg_size_arg_copy and const_pos_unknown_copy), "
            "always declare a local primitive stack array inside case_<id> (such as int buf[8] = {1,2,3,4,5,6,7,8}; or char dst[16] = {0};), "
            "never a file-scope static table or struct array (struct arrays are not recognized as known-capacity sinks), "
            "to avoid missing_target_sink and initialization-loop sinks. For direct_oob_index trigger idx=8 without an "
            "upper guard; for off_by_one_index use idx > 8 and trigger idx=8; for "
            "negative_index_oob guard only idx >= 8 and trigger idx=-1; for "
            "non_exiting_bounds_check inspect idx >= 8 but fall through to the sink. "
            "For oob_lib_copy_sink prefer memset(dst, 1, n) "
            "or memcpy(dst, src, n) with a larger fixed source such as char src[64] "
            "= {1}, so the destination is the fault. For neg_size_arg_copy use "
            "unknown-capacity pointer parameters such as int copy_chunk(char *dst, "
            "const char *src, int len), signed int len, and only an upper guard "
            "if (len > 16) { return -1; }; put memcpy(dst, src, len); and "
            "return dst[0]; on separate lines, then in main pass char dst[16] = {0}; "
            "char src[64] = {1}; and atoi(argv[1]), with trigger len=-1 for ASan "
            "negative-size-param and benign len=4 while retaining return dst[0];. "
            "For early_return_bounds_guard "
            "use if (idx < 0 || idx >= 8) { return -1; } return buf[idx]; or two "
            "consecutive lower/upper guards. For early_goto_bounds_guard use "
            "if (idx < 0 || idx >= 8) { goto out; } return buf[idx]; out: return -1; "
            "with no calls inside the guard. For positive_range_branch use "
            "if (idx >= 0 && idx < 8) { return buf[idx]; } return -1;. "
            "For clamp_bound use branches, never a branchless bit mask: "
            "if (idx < 0) { idx = 0; } if (idx >= 8) { idx = 7; } return buf[idx]; "
            "or if (n > 16) { n = 16; } memset(dst, 1, n);. For bounded_loop_index "
            "use for (int i = 0; i < n; i++) { if (i >= 8) { break; } sum += buf[i]; }; "
            "trigger n=12 enters break and benign n=3 reaches buf[i]. "
            "In benign_args, put a valid positive input that reaches the target sink "
            "or loop first, for example benign_args: [[\"3\"]]; never put a "
            "loop-skipping [\"0\"] first. For const_in_bounds_index use one "
            "fixed stack array such as int buf[8] = {1,2,3,4,5,6,7,8}; and one "
            "compile-time in-bounds access buf[2], with a separate preceding line "
            "if (idx <= 0) { return -1; } so trigger idx=0 exits and benign idx=1 "
            "reaches buf[2]; do not use malloc or a second array subscript."
            " For const_oob_index use int buf[8] = {1,2,3,4,5,6,7,8}; "
            "if (idx == 0) { return buf[0]; } then on a separate line "
            "return buf[8]; trigger_args [\"1\"] crashes and benign_args "
            "[[\"0\"]] returns normally. For const_pos_unknown_copy use "
            "int copy_const(char *dst, const char *src, int flag) with "
            "if (flag <= 0) { return -1; } then memcpy(dst, src, 4); and "
            "return dst[0]; in main pass char dst[16] = {0}; "
            "char src[64] = {1}; and atoi(argv[1]); trigger_args [\"0\"] "
            "returns early and benign_args [[\"1\"]] reaches memcpy safely."
            " Use fresh witness id and scenario_tag values on every round."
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
        family="uninit_ptr", stem="uninitptr", language="c", std="c11",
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
            "Generate 10-60 line C11 witnesses with #include <stddef.h>, "
            "<stdlib.h>, <stdio.h>, <string.h>, and no custom #define macros. "
            "Driver uses int flag=argc>1?atoi(argv[1]):1; trigger_args "
            "[\"0\"], benign_args [[\"1\"]]. Trigger takes an exclusive "
            "branch without crashing for W-; benign reaches sink normally. "
            "conditional_uninit_deref: struct item obj={7}; struct item *p; "
            "if(flag){p=&obj;} return p->v. uninit_ptr_free: int *p; "
            "if(flag){p=malloc(sizeof(int)); if(!p)return -1; *p=7;} "
            "free(p); return 0. uninit_ptr_lib_arg: const char *s; "
            "if(flag){s=\"hello\";} return (int)strlen(s). "
            "non_exiting_uninit_branch: struct item *p; int warn=0; "
            "if(flag){p=&obj;}else{warn=1;} return p->v+warn. "
            "uninit_struct_ptr_field: struct holder { struct item *ptr; }; "
            "struct holder h; if(flag){h.ptr=&obj;} return h.ptr->v. "
            "early_return_uninit_branch: if(flag){p=&obj;}else"
            "{log_uninit(\"missing\");return -1;} return p->v; or "
            "if(!flag){return -1;} p=&obj; return p->v. "
            "early_goto_uninit_branch: if(flag){p=&obj;}else{goto out;} "
            "return p->v; out:return -1; sole goto and label after sink. "
            "both_branches_init: if(flag){p=&a;}else{p=&b;} return p->v. "
            "out_param_helper_init: same-file static int init_ptr(int ok,"
            "struct item **out,struct item *src){if(!ok)return -1;"
            "*out=src;return 0;} then if(init_ptr(flag,&p,&obj)!=0)"
            "{return -1;} return p->v. init_to_null_and_guard: "
            "struct item *p=NULL; if(flag){p=&obj;} if(!p){return -1;} "
            "return p->v. assigned_copy_in_branch: declare initialized "
            "struct item a={7}, b={9}; struct item *p=&a, *q=&b; "
            "then if(!flag){struct item *tmp; tmp=p; p=q; q=tmp;} "
            "and a separate return q->v; after the branch. Keep tmp "
            "uninitialized at declaration, never dereference tmp or p; "
            "trigger [\"0\"] enters the branch and benign [[\"1\"] skips "
            "it, with neither input crashing. First benign input must "
            "reach sink without leak or crash."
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
        family="fmtstr", stem="fmtstr", language="c", std="c11",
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
            "Generate 10-60 line C11 witnesses with #include <stdio.h>, "
            "<string.h>, <stddef.h> and no custom #define macros. Pass argv[1] "
            "as const char *msg, defaulting to \"ok\" if absent. Use "
            "trigger_args [\"%s%s%s%s%s%s%s%s\"] and benign_args [[\"hello\"]]. "
            "The first benign input must reach the format sink and return "
            "normally. direct_printf_var: return printf(msg) or "
            "fprintf(stderr,msg). direct_snprintf_var: char buf[64]; return "
            "snprintf(buf,sizeof(buf),msg) or sprintf(buf,msg). "
            "local_copy_fmt: char fmt[64]; strncpy(fmt,msg,sizeof(fmt)-1); "
            "fmt[sizeof(fmt)-1]='\\0'; return snprintf(buf,sizeof(buf),fmt). "
            "non_exiting_percent_check: int flag=0; if (strchr(msg,'%')) "
            "{ flag=1; } return snprintf(buf,sizeof(buf),msg)+flag. "
            "conditional_tainted_fmt: const char *fmt=(msg[0]!='\\0')?"
            "msg:\"ok\"; return snprintf(buf,sizeof(buf),fmt). "
            "early_return_percent_guard: if (strchr(msg,'%')) { return -1; } "
            "return snprintf(buf,sizeof(buf),msg). early_goto_percent_guard: "
            "if (strchr(msg,'%')) { goto out; } return snprintf(buf,sizeof(buf),"
            "msg); out: return -1; guard contains only goto and label follows "
            "the sink. positive_safe_fmt_branch: if (!strchr(msg,'%')) "
            "{ return snprintf(buf,sizeof(buf),msg); } return -1; benign "
            "returns inside if. literal_fmt_fallback_rebind: const char *fmt=msg; "
            "if (strchr(msg,'%')) { fmt=\"safe\"; } return snprintf(buf,"
            "sizeof(buf),fmt). const_format_literal: const char *fmt=\"%s\"; "
            "if (strchr(msg,'%')) { fmt=\"sanitized\"; } return snprintf(buf,"
            "sizeof(buf),fmt,msg); all format sources are literals. "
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
        family="dbz", stem="dbz", language="c", std="c11", oracle="ubsan_asan",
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
            "Generate 10-60 line C11 witnesses with #include <stdlib.h> and "
            "#include <stdio.h>, no custom #define macros. Use a fixed small "
            "positive numerator such as 100 or 12, never INT_MIN / -1. "
            "The first benign_args input must reach the target divide/remainder "
            "sink without crashing. direct_div_zero: int d=atoi(argv[1]); "
            "return 100 / d; trigger [\"0\"], benign [[\"2\"]]. "
            "direct_rem_zero: return 100 % d; trigger [\"0\"], benign [[\"3\"]]. "
            "assign_div_rem_zero: int x=100; x /= d; return x; or x %= d; "
            "trigger [\"0\"], benign [[\"4\"]]. "
            "non_exiting_zero_check: int flag=0; if (d==0) { flag=1; } "
            "return (100 / d)+flag; the check must not exit or change d. "
            "expr_divisor_zero: return 100 / (d-1) or 100 % (d-1); "
            "trigger [\"1\"], benign [[\"3\"]]. "
            "early_return_zero_guard: if (d==0) { return -1; } return 100/d; "
            "also allow if (!d) or if (d<=0). "
            "early_goto_zero_guard: if (d==0) { goto out; } return 100/d; "
            "out: return -1; the guard contains only goto and label follows sink. "
            "positive_nonzero_branch: if (d!=0) { return 100/d; } return -1; "
            "benign returns inside if; only trigger reaches outer return. "
            "clamp_or_default_divisor: if (d==0) { d=1; } return 100/d; "
            "trigger enters the if, benign skips it. "
            "short_circuit_zero_guard: if (d!=0 && 12 % d==0) { return 1; } "
            "return 0; trigger short-circuits to outer return, benign [\"3\"] "
            "enters if and returns inside; avoid ternary or bare return form. "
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
        family="alloc_ovf", stem="allocovf", language="c", std="c11",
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
            "Generate 10-60 line C11 witnesses with #include <stddef.h>, "
            "<stdint.h>, <stdlib.h>, and <stdio.h>; define no custom #define macros. "
            "Parse 64-bit unsigned argv with strtoull(argv[1], NULL, 10), not "
            "atoi or strtol. Use decimal trigger strings or SIZE_MAX, never "
            "unsigned-underflow expressions such as 0UL - 1UL in driver or stubs. "
            "For every W+ inline the overflowing multiplication or addition "
            "directly inside malloc(...) or realloc(...); do not assign it to bytes "
            "first, so the sanitizer location lies in the allocation call. "
            "Only builtin_overflow_check W- may use an output bytes variable. "
            "mul_size_overflow: malloc(count * 16) or malloc(count * "
            "sizeof(struct item)), count size_t, trigger 2305843009213693953, "
            "benign_args [[\"4\"]]. add_size_overflow: malloc(len + 16), "
            "trigger 18446744073709551605, benign_args [[\"16\"]]. "
            "non_exiting_ovf_check: if (count > SIZE_MAX / 16) set a flag but "
            "continue to malloc(count * 16). narrow_type_trunc_alloc: uint32_t n "
            "parsed as (uint32_t)strtoull(argv[1], NULL, 10), then malloc(n * 16u); "
            "trigger 268435457, benign_args [[\"4\"]]; the multiplication must "
            "evaluate in 32 bits, not in 64 bits before a narrowing cast. "
            "realloc_size_overflow: allocate base with malloc(32), check it, "
            "then realloc(base, count * 16), freeing correctly on benign input. "
            "early_return_ovf_guard: if (count > SIZE_MAX / 16) return -1 before "
            "malloc(count * 16), or len > SIZE_MAX - 16 before malloc(len + 16). "
            "early_goto_ovf_guard: the same bound guard directly goes to a label "
            "strictly after the sink, with no function call in the guard. "
            "positive_bound_branch: use if (count <= SIZE_MAX / 16) "
            "{ void *p = malloc(count * 16); if (!p) { return -1; } "
            "free(p); return 0; } return -1; so benign returns inside the if "
            "and only the overflow trigger reaches the outer return -1. "
            "clamp_size_before_alloc: use if (count > 64) count = 64 before "
            "malloc(count * 16), or if (len > 1024) len = 1024 before "
            "malloc(len + 16); never clamp to SIZE_MAX / K because the resulting "
            "allocation is too large. Trigger 2305843009213693953 and benign "
            "input 4. builtin_overflow_check: size_t bytes = 0; "
            "if (__builtin_mul_overflow(count, 16, &bytes)) return -1; then "
            "malloc(bytes), or use __builtin_add_overflow. The first benign_args "
            "entry must reach the target allocation sink without a leak or crash."
            " unit_factor_mul: for size_t n parsed with strtoull, use "
            "if (n == 0) { return -1; } void *p = malloc(n * sizeof(char)); "
            "if (!p) { return -1; } free(p); return 0; with no upper bound "
            "guard, trigger_args [\"0\"] and benign_args [[\"16\"]], neither crashing."
            " Follow the unsigned size_t count = strtoull(...) patterns directly at function top level (never use signed long/intptr_t diff or wrap malloc inside an extra bare { ... } block for early_goto_ovf_guard), and use fresh witness id and scenario_tag values on every round."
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
        family="cpp_uam", stem="cppuam", language="c++", std="c++17", oracle="ubsan_asan",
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
            "Use static for non-case helper functions. Prefer auto p = std::make_unique<Obj>(Obj{1}); "
            "auto q = std::move(p), avoiding direct p(...) initialization. W+: direct move assignment, "
            "by-value move call, conditional unguarded move, non-exiting null check, or raw get after move. "
            "W-: use argv to control a conditional move: benign skips it and reaches the sink; trigger "
            "takes an early return guard, positive branch guard, non-null reinit/reset, or exclusive "
            "branch. Reinit must use p.reset(new Obj{...}) or p = std::make_unique<Obj>(...), "
            "never argument-free p.reset()."
            " For early_return_guard, parse int flag = argc > 1 ? std::atoi(argv[1]) : 0; in main and pass int flag to case_<id>(int flag); place a braced top-level null guard strictly after the conditional move, never nested inside the move if: if (flag) { auto q = std::move(p); (void)q; } if (!p) { return -1; } return p->v; (trigger_args [\"1\"], benign_args [[\"0\"]]). Use fresh witness id and scenario_tag values on every round."),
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
        family="cpp_ptr_uaf", stem="cppptruaf", language="c++", std="c++17",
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
            "Use static for non-entry helpers. W+ must free the owned heap object: "
            "owner.reset(), owner = nullptr, owner = std::make_unique<T>(...), or "
            "consume(std::move(owner)) with a by-value unique_ptr parameter. "
            "A same-scope auto q = std::move(owner) does not free it and is not UAF. "
            "W- use one raw->v or *raw sink and argv-selected branches: benign skips "
            "the guard and reaches the sink; trigger takes an early return, rebinds raw "
            "after non-null reset or make_unique, releases ownership, or takes the "
            "exclusive branch. "
            "Always parse int flag = argc > 1 ? std::atoi(argv[1]) : 0; in main and pass int flag into case_<id>(int flag) — never pass char** argv, index argv[...], or call std::string/operator==/iostream << inside case_<id> (ArraySubscriptExpr counts as an extra sink and any CXXOperatorCallExpr misclassifies reset_after_get). "
            "Initialize with auto owner = std::make_unique<Obj>(Obj{1}); auto *raw = owner.get(); (no extra owner->v writes). "
            "For W+ reset_after_get, use unconditional owner.reset(); return raw->v; inside case_<id>() with no if, no operator=, and no << (call case_<id>() under if (flag) in main with trigger_args [\"1\"] and benign_args [[\"0\"]] so trigger crashes and benign skips it and prints VR_RET=0). "
            "For W- axes (trigger_args [\"1\"], benign_args [[\"0\"]]): early_return_guard must mutate owner before returning: if (flag) { owner.reset(); return -1; } return raw->v;; rebind_raw_guard uses if (flag) { owner.reset(new Obj{2}); raw = owner.get(); } return raw->v;; release_ownership_guard uses Obj *owned = nullptr; if (flag) { owned = owner.release(); } int v = raw->v; delete owned; return v; (one raw->v sink after the if, delete strictly after the sink); exclusive_else_branch uses if (flag) { owner.reset(); return -1; } else { return raw->v; }. "
            "Use fresh witness id and scenario_tag values on every round."),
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
        family="cpp_dangling_view", stem="cppdview", language="c++", std="c++17",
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
            "Use strings of at least 48 bytes, such as std::string(48, 'a'), and "
            "append(64, 'b') to bypass the 15-byte small-string optimization and "
            "make ASan heap-use-after-free observable. W+ axes: temp_return_string_view, "
            "temp_cstr_pointer, mutate_append_after_view, cond_reassign_after_view. "
            "W- axes: early_return_guard, rebind_view_guard, owning_local_string_guard, "
            "exclusive_else_branch. Keep exactly one read sink: (unsigned char)sv[0], "
            "(unsigned char)p[0], or (unsigned char)*p. Use argv-controlled flag branches "
            "so trigger and benign execute different coverage regions. For owning local: "
            "std::string owned(48, 'b'); if (flag) { owned = make_str(); } "
            "std::string_view sv = owned; return (unsigned char)sv[0]; "
            "capture the view after ownership transfer and do not mutate owned afterward."),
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
        family="cpp_vec_invalid", stem="cppvecinv", language="c++", std="c++17",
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
            "Start with std::vector<int> v = {1, 2}; push_back, resize(16, ...), or "
            "reserve(16) to force heap reallocation and ASan heap-use-after-free. "
            "W+ axes: push_back_after_data_ptr, push_back_after_elem_ref, "
            "reserve_or_resize_after_addr, cond_mutate_unguarded. For "
            "reserve_or_resize_after_addr, use v.reserve(flag ? 2 : 32) "
            "before int *p = &v[0], then unconditionally v.resize(16, 3) "
            "and return *p; flag=1 reallocates, flag=0 keeps capacity, and "
            "both reach the same dereference sink. For "
            "cond_mutate_unguarded, capture int *p = v.data(), conditionally "
            "call v.resize(16, 3) under flag, then read *p after the branch; "
            "do not reserve or use an element reference in that witness. W- axes: "
            "early_return_guard, rebind_ptr_guard, post_mutate_capture_guard, "
            "exclusive_else_branch. Use an argv-controlled flag to make trigger and "
            "benign cover different regions. For post capture: std::vector<int> v = "
            "{1, 2}; if (flag) { v.push_back(3); } int *p = v.data(); return *p. "
            "For exclusive_else_branch: std::vector<int> v = {1, 2}; int *p = v.data(); "
            "if (flag) { v.resize(16, 3); return 0; } else { return *p; } with "
            "trigger_args setting flag=1 (entering the mutation branch) and benign_args "
            "setting flag=0 (entering the else branch to reach *p). "
            "For loop_local_ref_reinit use a fixed-count, multi-basic-block "
            "for (int i = 0; i < 3; ++i) { int &r = v[0]; acc += r; "
            "if (flag) { v.push_back(i); } } with a local element reference or "
            "pointer initialized and read before the conditional mutation in "
            "every iteration. flag=0 reaches the sink three times, while flag=1 "
            "enters the mutation branch and creates a trigger-only region. "
            "Use fresh witness id and scenario_tag "
            "values on every calibration round; never reuse identifiers listed "
            "in prior_outcomes, even for the same axis. Keep one pointer or "
            "reference read sink."),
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


def source_ext(language):
    return ".cpp" if language == "c++" else ".c"
