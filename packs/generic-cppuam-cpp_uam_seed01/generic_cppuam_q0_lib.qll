import cpp
import generic_cppuam_contract
import semmle.code.cpp.controlflow.Dominance

private predicate isUserFunction(Function f) {
  f.getFile().getRelativePath() != "" and
  not f.getFile().getRelativePath().matches("/usr/%")
}

private predicate isUniquePtrType(Type t) {
  t.getUnderlyingType().(Class).hasQualifiedName("std", "unique_ptr")
}

private predicate isStdMoveCall(FunctionCall call) {
  call.getTarget().hasQualifiedName("std", "move")
}

private Variable movedVariable(FunctionCall mv) {
  exists(VariableAccess va |
    isStdMoveCall(mv) and
    va = mv.getArgument(0).getUnconverted() and
    result = va.getTarget()
  )
}

private Variable movedVariableFromExpr(Expr e) {
  exists(FunctionCall mv |
    mv = e and
    isStdMoveCall(mv) and
    result = movedVariable(mv)
  )
  or
  exists(VariableAccess va |
    va = e.getUnconverted() and
    result = va.getTarget()
  )
}

private predicate byValueUniquePtrParam(FunctionCall call, int idx) {
  exists(Parameter p |
    p = call.getTarget().getParameter(idx) and
    isUniquePtrType(p.getType())
  )
}

private predicate moveTransfer(Expr source, Variable v, string slot) {
  exists(FunctionCall mv, ConstructorCall cc |
    source = mv and
    isStdMoveCall(mv) and
    v = movedVariable(mv) and
    cc.getAnArgument() = mv and
    slot = "std_move_transfer"
  )
  or
  exists(FunctionCall mv, FunctionCall assign |
    source = mv and
    isStdMoveCall(mv) and
    v = movedVariable(mv) and
    assign.getTarget().(MemberFunction).hasName("operator=") and
    assign.getArgument(0) = mv and
    slot = "std_move_transfer"
  )
  or
  exists(FunctionCall mv, FunctionCall call, int idx |
    source = mv and
    isStdMoveCall(mv) and
    v = movedVariable(mv) and
    call.getArgument(idx) = mv and
    byValueUniquePtrParam(call, idx) and
    slot = "by_value_move_call"
  )
  or
  exists(Expr arg, FunctionCall call, int idx |
    source = arg and
    customMoveConsumeCall(call, idx) and
    call.getArgument(idx) = arg and
    v = movedVariableFromExpr(arg) and
    slot = "contract_move_consume"
  )
}

private predicate variableUse(Expr e, Variable v) {
  exists(VariableAccess va |
    va = e and
    va.getTarget() = v
  )
}

private predicate cfgReaches(BasicBlock start, BasicBlock target) {
  start = target
  or
  exists(BasicBlock mid |
    start.getASuccessor() = mid and
    cfgReaches(mid, target)
  )
}

private predicate after(Expr source, Expr sink) {
  exists(BasicBlock sb, BasicBlock tb |
    sb = source.getBasicBlock() and
    tb = sink.getBasicBlock() and
    (
      exists(int p1, int p2 |
        sb = tb and
        sb.getNode(p1) = source and
        sb.getNode(p2) = sink and
        p1 < p2
      )
      or
      exists(BasicBlock succ |
        sb != tb and
        sb.getASuccessor() = succ and
        cfgReaches(succ, tb)
      )
    )
  )
}

predicate site(Expr source, Expr sink, string slot) {
  exists(Variable v, Function f |
    moveTransfer(source, v, slot) and
    variableUse(sink, v) and
    f = source.getEnclosingFunction() and
    f = sink.getEnclosingFunction() and
    isUserFunction(f) and
    after(source, sink)
  )
}

predicate alert(Expr source, Expr sink) {
  site(source, sink, "by_value_move_call")
  or
  site(source, sink, "contract_move_consume")
}

predicate gap(Expr source, Expr sink) {
  site(source, sink, "std_move_transfer")
}
