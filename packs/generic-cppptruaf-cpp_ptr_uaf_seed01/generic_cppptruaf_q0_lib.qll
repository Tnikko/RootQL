import cpp
import generic_cppptruaf_contract
import semmle.code.cpp.controlflow.Dominance

private predicate userFunction(Function f) {
  f.getFile().getRelativePath() != "" and
  not f.getFile().getRelativePath().matches("/usr/%")
}

private predicate isUniquePtrVar(Variable v) {
  v.getType().getUnderlyingType().(Class).hasQualifiedName("std", "unique_ptr")
}

private predicate callOnUniquePtr(FunctionCall c, Variable v, string name) {
  c.getQualifier().(VariableAccess).getTarget() = v and
  c.getTarget().getName() = name and
  isUniquePtrVar(v)
}

private predicate getCall(FunctionCall c, Variable v) {
  callOnUniquePtr(c, v, "get")
}

private predicate resetCall(FunctionCall c, Variable v) {
  callOnUniquePtr(c, v, "reset")
}

private predicate assignCall(FunctionCall c, Variable v) {
  callOnUniquePtr(c, v, "operator=")
}

private predicate moveCall(FunctionCall c, Variable v) {
  c.getTarget().hasQualifiedName("std", "move") and
  exists(Expr arg | arg = c.getArgument(0) and arg.(VariableAccess).getTarget() = v)
}

private predicate byValueMoveArgument(FunctionCall outer, FunctionCall move) {
  exists(int i, Parameter p |
    outer.getArgument(i) = move and
    p = outer.getTarget().getParameter(i) and
    p.getType().getUnderlyingType().(Class).hasQualifiedName("std", "unique_ptr")
  )
}

private predicate blockReaches(Function f, Variable v, BasicBlock a, BasicBlock b) {
  userFunction(f) and isUniquePtrVar(v) and a = b
  or
  userFunction(f) and isUniquePtrVar(v) and
  exists(BasicBlock mid |
    a.getASuccessor() = mid and
    blockReaches(f, v, mid, b)
  )
}

private predicate exprBefore(Function f, Variable v, Expr source, Expr sink) {
  userFunction(f) and isUniquePtrVar(v) and
  source.getEnclosingFunction() = f and
  sink.getEnclosingFunction() = f and
  exists(BasicBlock sb, BasicBlock tb, int si, int ti |
    sb = source.getBasicBlock() and
    tb = sink.getBasicBlock() and
    sb.getNode(si) = source and
    tb.getNode(ti) = sink and
    (
      sb = tb and si < ti
      or
      sb != tb and blockReaches(f, v, sb, tb)
    )
  )
}

predicate site(Expr source, Expr sink, string slot) {
  exists(Variable v, Function f, FunctionCall g, FunctionCall inv |
    slot = "owner_reset_or_reassign" and
    getCall(g, v) and
    source = g and
    (resetCall(inv, v) or assignCall(inv, v)) and
    sink = inv and
    exprBefore(f, v, source, sink)
  )
  or
  exists(Variable v, Function f, FunctionCall g, FunctionCall move, FunctionCall outer |
    slot = "owner_by_value_move" and
    getCall(g, v) and
    source = g and
    moveCall(move, v) and
    byValueMoveArgument(outer, move) and
    sink = outer and
    exprBefore(f, v, source, sink)
  )
  or
  exists(Variable v, Function f, FunctionCall g, FunctionCall call, int argIndex, Expr arg |
    slot = "contract_owner_invalidate" and
    getCall(g, v) and
    source = g and
    customOwnerInvalidateCall(call, argIndex) and
    arg = call.getArgument(argIndex) and
    arg.(VariableAccess).getTarget() = v and
    sink = call and
    exprBefore(f, v, source, sink)
  )
}

predicate alert(Expr source, Expr sink) {
  site(source, sink, _)
}

predicate gap(Expr source, Expr sink) {
  none()
}