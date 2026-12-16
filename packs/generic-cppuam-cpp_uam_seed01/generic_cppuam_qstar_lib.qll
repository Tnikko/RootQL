import cpp
import generic_cppuam_contract
import semmle.code.cpp.controlflow.Dominance

private predicate isUserFunction(Function f) {
  f.getFile().getRelativePath() != "" and
  not f.getFile().getRelativePath().matches("/usr/%")
}

private predicate isUniquePtrType(Type t) {
  exists(Class c |
    c = t.getUnderlyingType() and
    c.hasQualifiedName("std", "unique_ptr")
  )
  or
  exists(Class c |
    c = t and
    c.hasQualifiedName("std", "unique_ptr")
  )
  or
  t.toString().matches("std::unique_ptr<%")
}

private predicate isStdMoveCall(FunctionCall call) {
  exists(Function target |
    target = call.getTarget() and
    target.hasQualifiedName("std", "move")
  )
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
    mv = e.getUnconverted() and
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
  exists(Function target, Parameter p |
    target = call.getTarget() and
    p = target.getParameter(idx) and
    isUniquePtrType(p.getType())
  )
}

private predicate moveTransfer(Expr source, Variable v, string slot) {
  exists(FunctionCall mv, ConstructorCall cc |
    source = mv and
    isStdMoveCall(mv) and
    v = movedVariable(mv) and
    cc.getAnArgument() = mv and
    isUniquePtrType(cc.getType()) and
    slot = "std_move_transfer"
  )
  or
  exists(FunctionCall mv, FunctionCall assign |
    source = mv and
    isStdMoveCall(mv) and
    v = movedVariable(mv) and
    assign.getTarget().hasName("operator=") and
    assign.getArgument(0) = mv and
    isUniquePtrType(assign.getQualifier().getType()) and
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
  or
  exists(FunctionCall mv |
    source = mv and
    isStdMoveCall(mv) and
    v = movedVariable(mv) and
    isUniquePtrType(v.getType()) and
    slot = "std_move_transfer"
  )
}

private predicate exprRefersToVariable(Expr e, Variable v) {
  exists(VariableAccess va |
    va = e.getUnconverted() and
    va.getTarget() = v
  )
  or
  exists(FunctionCall boolCall |
    boolCall = e.getUnconverted() and
    boolCall.getTarget().hasName("operator bool") and
    exists(VariableAccess va |
      va = boolCall.getQualifier().getUnconverted() and
      va.getTarget() = v
    )
  )
}

private predicate isNullLiteral(Expr e) {
  exists(Literal lit |
    lit = e.getUnconverted() and
    (
      lit.getValue() = "0"
      or
      lit.getValue() = "nullptr"
    )
  )
}

private predicate nullTest(Expr cond, Variable v, boolean nullWhenTrue) {
  exists(NotExpr n |
    cond = n and
    exprRefersToVariable(n.getOperand(), v) and
    nullWhenTrue = true
  )
  or
  exprRefersToVariable(cond, v) and
  nullWhenTrue = false
  or
  exists(EQExpr eq, Expr nullOperand, Expr other |
    cond = eq and
    nullOperand = eq.getAnOperand() and
    isNullLiteral(nullOperand) and
    other = eq.getAnOperand() and
    other != nullOperand and
    exprRefersToVariable(other, v) and
    nullWhenTrue = true
  )
  or
  exists(NEExpr ne, Expr nullOperand, Expr other |
    cond = ne and
    nullOperand = ne.getAnOperand() and
    isNullLiteral(nullOperand) and
    other = ne.getAnOperand() and
    other != nullOperand and
    exprRefersToVariable(other, v) and
    nullWhenTrue = false
  )
}

private predicate branchExits(Stmt branch) {
  branch instanceof ReturnStmt
  or
  exists(ReturnStmt ret |
    ret.getParent+() = branch
  )
}

private predicate derefQualifierVariable(Expr q, Variable v) {
  exists(VariableAccess va |
    va = q.getUnconverted() and
    va.getTarget() = v
  )
  or
  exists(FunctionCall arrow |
    arrow = q.getUnconverted() and
    arrow.getTarget().hasName("operator->") and
    derefQualifierVariable(arrow.getQualifier(), v)
  )
  or
  exists(FunctionCall get |
    get = q.getUnconverted() and
    get.getTarget().hasName("get") and
    derefQualifierVariable(get.getQualifier(), v)
  )
}

private predicate dereferenceOfVariable(Expr sink, Variable v) {
  exists(PointerFieldAccess pf |
    sink = pf and
    derefQualifierVariable(pf.getQualifier(), v)
  )
  or
  exists(OverloadedPointerDereferenceExpr op |
    sink = op and
    (
      derefQualifierVariable(op.getQualifier(), v)
      or
      derefQualifierVariable(op.getExpr(), v)
    )
  )
}

private predicate sameBlockOrder(Expr first, Expr second) {
  exists(BasicBlock bb, int p1, int p2 |
    bb = first.getBasicBlock() and
    bb = second.getBasicBlock() and
    bb.getNode(p1) = first and
    bb.getNode(p2) = second and
    p1 < p2
  )
  or
  exists(BasicBlock bb |
    bb = first.getBasicBlock() and
    bb = second.getBasicBlock() and
    (
      first.getLocation().getStartLine() < second.getLocation().getStartLine()
      or
      first.getLocation().getStartLine() = second.getLocation().getStartLine() and
      first.getLocation().getStartColumn() < second.getLocation().getStartColumn()
    )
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
      sameBlockOrder(source, sink)
      or
      sb != tb and
      exists(BasicBlock succ |
        sb.getASuccessor() = succ and
        cfgReaches(succ, tb)
      )
    )
  )
}

private predicate nullGuardAfterSource(Expr source, Expr sink, Variable v) {
  exists(IfStmt ifs, Expr cond, boolean nullWhenTrue, BasicBlock guardBlock, BasicBlock sinkBlock |
    cond = ifs.getCondition().getUnconverted() and
    nullTest(cond, v, nullWhenTrue) and
    guardBlock = cond.getBasicBlock() and
    sinkBlock = sink.getBasicBlock() and
    bbDominates(guardBlock, sinkBlock) and
    after(source, cond) and
    (
      nullWhenTrue = true and
      exists(Stmt thenBranch |
        thenBranch = ifs.getThen() and
        branchExits(thenBranch)
      )
      or
      nullWhenTrue = false and
      exists(Stmt elseBranch |
        elseBranch = ifs.getElse() and
        branchExits(elseBranch)
      )
    )
  )
}

private predicate reinitializesVariable(Expr e, Variable v) {
  exists(FunctionCall assign |
    e = assign and
    assign.getTarget().hasName("operator=") and
    exists(VariableAccess va |
      va = assign.getQualifier().getUnconverted() and
      va.getTarget() = v
    )
  )
  or
  exists(FunctionCall reset |
    e = reset and
    reset.getTarget().hasName("reset") and
    exists(VariableAccess va |
      va = reset.getQualifier().getUnconverted() and
      va.getTarget() = v
    )
  )
}

private predicate reinitializedBeforeSink(Expr source, Expr sink, Variable v) {
  exists(Expr reinit, BasicBlock rb, BasicBlock sb |
    reinitializesVariable(reinit, v) and
    after(source, reinit) and
    after(reinit, sink) and
    rb = reinit.getBasicBlock() and
    sb = sink.getBasicBlock() and
    (
      bbDominates(rb, sb)
      or
      sameBlockOrder(source, reinit)
    )
  )
}

predicate site(Expr source, Expr sink, string slot) {
  exists(Variable v, Function f |
    moveTransfer(source, v, slot) and
    dereferenceOfVariable(sink, v) and
    f = source.getEnclosingFunction() and
    f = sink.getEnclosingFunction() and
    isUserFunction(f) and
    after(source, sink) and
    not nullGuardAfterSource(source, sink, v) and
    not reinitializedBeforeSink(source, sink, v)
  )
}

predicate alert(Expr source, Expr sink) {
  exists(string slot |
    site(source, sink, slot)
  )
}

predicate gap(Expr source, Expr sink) {
  none()
}
