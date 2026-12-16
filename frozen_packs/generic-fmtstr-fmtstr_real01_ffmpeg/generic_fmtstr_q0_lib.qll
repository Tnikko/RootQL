import cpp
import generic_fmtstr_contract
import semmle.code.cpp.dataflow.new.DataFlow
import semmle.code.cpp.controlflow.Guards
import semmle.code.cpp.controlflow.Dereferenced
import semmle.code.cpp.controlflow.Dominance
import semmle.code.cpp.controlflow.Nullness

/** True when an expression is a literal constant format string. */
private predicate constantFmt(Expr e) {
  e instanceof StringLiteral
  or e instanceof CharLiteral
}

/** True for format arguments that are not provably constant. */
private predicate nonConstantFmt(Expr e) {
  not constantFmt(e)
}

/** Maps a standard formatting call to its format argument index and slot. */
private predicate stdFmt(FunctionCall call, int idx, string slot) {
  exists(string name | name = call.getTarget().getName() |
    (name = "printf" or name = "vprintf") and idx = 0 and slot = "std_fmt_printf"
    or
    (name = "fprintf" or name = "vfprintf") and idx = 1 and slot = "std_fmt_printf"
    or
    (name = "sprintf" or name = "vsprintf") and idx = 1 and slot = "std_fmt_buffer"
    or
    (name = "snprintf" or name = "vsnprintf") and idx = 2 and slot = "std_fmt_buffer"
  )
}

/** A formatting sink whose format argument is nonconstant. */
private predicate isSink(FunctionCall call, int idx, string slot) {
  stdFmt(call, idx, slot) and nonConstantFmt(call.getArgument(idx))
  or
  customFormatCall(call, idx)
  and slot = "contract_fmt_call"
  and nonConstantFmt(call.getArgument(idx))
}

/** A local source expression whose origin is attacker-controlled (parameter, global, or call result). */
private predicate attackerOrigin(Expr o) {
  exists(VariableAccess va | va = o |
    va.getTarget() instanceof Parameter or
    va.getTarget() instanceof GlobalVariable
  )
  or
  o instanceof FunctionCall
}

/** Does the source derive locally from an attacker-controlled origin? */
private predicate attackerControlled(Expr src) {
  exists(Expr o | (o = src or DataFlow::localExprFlow(o, src)) and attackerOrigin(o))
}

/** All format-argument sites: the format argument or any local source feeding it. */
predicate site(Expr source, Expr sink, string slot) {
  exists(FunctionCall call, int idx, Expr fmt |
    isSink(call, idx, slot) and
    fmt = call.getArgument(idx) and
    sink = call and
    (source = fmt or DataFlow::localExprFlow(source, fmt)) and
    source.getEnclosingFunction() = call.getEnclosingFunction()
  )
}

/** Confirmed attacker-influenced nonconstant format. */
predicate alert(Expr source, Expr sink) {
  site(source, sink, _) and attackerControlled(source)
}

/** Nonconstant format site with a non-attacker (unresolved) local origin. */
predicate gap(Expr source, Expr sink) {
  site(source, sink, _) and not attackerControlled(source)
}
