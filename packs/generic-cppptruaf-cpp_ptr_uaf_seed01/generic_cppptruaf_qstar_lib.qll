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
  (c.getTarget().hasQualifiedName("std", "move") or c.getTarget().getName() = "move") and
  exists(Expr arg | arg = c.getArgument(0).getUnconverted() and arg.(VariableAccess).getTarget() = v)
}

private predicate byValueMoveArgument(FunctionCall outer, FunctionCall move) {
  exists(int i, Parameter p, Expr arg |
    arg = outer.getArgument(i) and
    p = outer.getTarget().getParameter(i) and
    p.getType().getUnderlyingType().(Class).hasQualifiedName("std", "unique_ptr") and
    (
      arg.getUnconverted() = move
      or
      exists(ConstructorCall ctor |
        arg.getUnconverted() = ctor and
        ctor.getArgument(0).getUnconverted() = move
      )
    )
  )
}

private predicate rawFromGet(Variable raw, Variable v, FunctionCall g) {
  getCall(g, v) and
  (
    exists(Initializer init |
      raw.getInitializer() = init and
      init.getExpr() = g
    )
    or
    exists(Assignment a |
      a.getLValue().(VariableAccess).getTarget() = raw and
      a.getRValue() = g
    )
  )
}

private predicate sinkExpr(Variable raw, Expr sink) {
  exists(PointerFieldAccess pfa |
    pfa.getQualifier().(VariableAccess).getTarget() = raw and
    sink = pfa
  )
  or
  exists(PointerDereferenceExpr pde |
    pde.getOperand().(VariableAccess).getTarget() = raw and
    sink = pde
  )
  or
  exists(OverloadedPointerDereferenceExpr opde |
    opde.getExpr().(VariableAccess).getTarget() = raw and
    sink = opde
  )
}

private predicate blockHasKill(Variable raw, BasicBlock bb) {
  exists(Assignment a |
    a.getBasicBlock() = bb and
    a.getLValue().(VariableAccess).getTarget() = raw
  )
}

private predicate cfgReach(Function f, BasicBlock a, BasicBlock b) {
  userFunction(f) and
  a.getEnclosingFunction() = f and
  b.getEnclosingFunction() = f and
  (
    a = b
    or
    exists(BasicBlock mid |
      a.getASuccessor() = mid and
      cfgReach(f, mid, b)
    )
  )
}

private predicate cfgBefore(Expr a, Expr b) {
  exists(Function f, BasicBlock ab, BasicBlock bb, int ai, int bi |
    f = a.getEnclosingFunction() and
    b.getEnclosingFunction() = f and
    ab = a.getBasicBlock() and
    bb = b.getBasicBlock() and
    ab.getNode(ai) = a and
    bb.getNode(bi) = b and
    (
      ab = bb and ai < bi
      or
      ab != bb and cfgReach(f, ab, bb)
    )
  )
}

private predicate reachNoKillTo(Function f, Variable raw, BasicBlock a, BasicBlock b) {
  userFunction(f) and
  a.getEnclosingFunction() = f and
  b.getEnclosingFunction() = f and
  (
    a = b
    or
    exists(BasicBlock mid |
      a.getASuccessor() = mid and
      (mid = b or not blockHasKill(raw, mid)) and
      reachNoKillTo(f, raw, mid, b)
    )
  )
}

private predicate pathInvalidationToSink(Function f, Variable v, Variable raw, Expr inv, Expr sink) {
  userFunction(f) and
  isUniquePtrVar(v) and
  exists(BasicBlock ib, BasicBlock sb, int ip, int sp |
    ib = inv.getBasicBlock() and
    sb = sink.getBasicBlock() and
    ib.getNode(ip) = inv and
    sb.getNode(sp) = sink and
    (
      ib = sb and
      ip < sp and
      not exists(int k, Assignment a |
        ib.getNode(k) = a and
        a.getLValue().(VariableAccess).getTarget() = raw and
        k > ip and
        k < sp
      )
      or
      ib != sb and
      not exists(int k, Assignment a |
        ib.getNode(k) = a and
        a.getLValue().(VariableAccess).getTarget() = raw and
        k > ip
      ) and
      not exists(int k, Assignment a |
        sb.getNode(k) = a and
        a.getLValue().(VariableAccess).getTarget() = raw and
        k < sp
      ) and
      exists(BasicBlock next |
        ib.getASuccessor() = next and
        (next = sb or not blockHasKill(raw, next)) and
        reachNoKillTo(f, raw, next, sb)
      )
    )
  )
}

private predicate invalidates(Variable v, Expr inv, string slot) {
  exists(FunctionCall c | resetCall(c, v) and inv = c and slot = "owner_reset_or_reassign")
  or
  exists(FunctionCall c | assignCall(c, v) and inv = c and slot = "owner_reset_or_reassign")
  or
  exists(FunctionCall move, FunctionCall outer |
    moveCall(move, v) and
    byValueMoveArgument(outer, move) and
    inv = outer and
    slot = "owner_by_value_move"
  )
  or
  exists(FunctionCall call, int argIndex, Expr arg |
    customOwnerInvalidateCall(call, argIndex) and
    arg = call.getArgument(argIndex) and
    arg.(VariableAccess).getTarget() = v and
    inv = call and
    slot = "contract_owner_invalidate"
  )
}

predicate site(Expr source, Expr sink, string slot) {
  exists(Function f, Variable v, Variable raw, FunctionCall g, Expr inv |
    userFunction(f) and
    source = g and
    rawFromGet(raw, v, g) and
    invalidates(v, inv, slot) and
    sinkExpr(raw, sink) and
    source.getEnclosingFunction() = f and
    sink.getEnclosingFunction() = f and
    inv.getEnclosingFunction() = f and
    cfgBefore(source, inv) and
    pathInvalidationToSink(f, v, raw, inv, sink)
  )
}

predicate alert(Expr source, Expr sink) {
  site(source, sink, _)
}

predicate gap(Expr source, Expr sink) {
  none()
}