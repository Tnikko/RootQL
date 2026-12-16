import cpp
import generic_fmtstr_contract
import semmle.code.cpp.dataflow.new.DataFlow
import semmle.code.cpp.controlflow.Guards
import semmle.code.cpp.controlflow.Dereferenced
import semmle.code.cpp.controlflow.Dominance
import semmle.code.cpp.controlflow.Nullness

private predicate stdFmtIndex(FunctionCall fc, int idx, string slot) {
  slot = "std_fmt_printf" and
  (
    (idx = 0 and (fc.getTarget().getName() = "printf" or fc.getTarget().getName() = "vprintf"))
    or
    (idx = 1 and (fc.getTarget().getName() = "fprintf" or fc.getTarget().getName() = "vfprintf"))
  )
  or
  slot = "std_fmt_buffer" and
  (
    (idx = 2 and (fc.getTarget().getName() = "snprintf" or fc.getTarget().getName() = "vsnprintf"))
    or
    (idx = 1 and (fc.getTarget().getName() = "sprintf" or fc.getTarget().getName() = "vsprintf"))
  )
}

private predicate safeArrayVariable(Variable v) {
  exists(Initializer init | init.getDeclaration() = v |
    (
      init.getExpr() instanceof StringLiteral
      or
      (
        exists(Expr c | c = init.getExpr().getAChild+()) and
        forall(Expr x | x = init.getExpr().getAChild+() | x instanceof StringLiteral)
      )
    )
  ) and
  not exists(AssignExpr a, VariableAccess lhs |
    lhs = a.getLValue() and lhs.getTarget() = v
  )
}

private predicate safeValue(Expr e) {
  e instanceof StringLiteral
  or
  exists(VariableAccess va, Parameter p |
    va = e and p = va.getTarget() and customFormatWrapperParam(p)
  )
  or
  exists(ConditionalExpr c | c = e and safeValue(c.getThen()) and safeValue(c.getElse()))
  or
  exists(FunctionCall fc, int i |
    fc = e and customSafeFormatTransform(fc, i) and safeValue(fc.getArgument(i))
  )
  or
  exists(ArrayExpr ae, VariableAccess base |
    ae = e and base = ae.getArrayBase() and safeArrayVariable(base.getTarget())
  )
}

private predicate writesTo(Variable v, Expr rhs) {
  exists(AssignExpr a, VariableAccess lhs |
    lhs = a.getLValue() and lhs.getTarget() = v and rhs = a.getRValue()
  )
  or
  exists(Initializer init | init.getDeclaration() = v and rhs = init.getExpr())
}

private predicate allWritesSafe(Variable v) {
  exists(Expr w | writesTo(v, w)) and
  not exists(Expr w | writesTo(v, w) and not safeValue(w))
}

private predicate definitelySafeFmt(Expr fmt) {
  safeValue(fmt)
  or
  exists(Variable v | fmt.(VariableAccess).getTarget() = v and allWritesSafe(v))
  or
  exists(Variable v | fmt.(VariableAccess).getTarget() = v and safeArrayVariable(v))
}

private predicate fmtArg(Expr source, FunctionCall sink, string slot) {
  exists(int idx | stdFmtIndex(sink, idx, slot) and source = sink.getArgument(idx))
  or
  exists(int idx |
    slot = "contract_fmt_call" and customFormatCall(sink, idx) and source = sink.getArgument(idx)
  )
}

predicate site(Expr source, Expr sink, string slot) {
  exists(FunctionCall fc |
    fmtArg(source, fc, slot) and sink = fc
  ) and
  source.getEnclosingFunction() = sink.getEnclosingFunction() and
  not definitelySafeFmt(source)
}

private predicate relatedValue(Expr a, Expr b) {
  a = b
  or DataFlow::localExprFlow(a, b)
  or DataFlow::localExprFlow(b, a)
  or exists(VariableAccess va, VariableAccess vb |
    va = a and vb = b and va.getTarget() = vb.getTarget()
  )
  or exists(VariableAccess va, VariableAccess vb, AssignExpr asg, VariableAccess lhs, VariableAccess rhs |
    va = a and vb = b and
    lhs = asg.getLValue() and rhs = asg.getRValue() and
    lhs.getTarget() = va.getTarget() and rhs.getTarget() = vb.getTarget()
  )
}

private predicate percentCall(FunctionCall chk, Expr val) {
  chk.getTarget().getName() = "strchr" and
  exists(Expr a0 | a0 = chk.getArgument(0) and relatedValue(val, a0)) and
  exists(CharLiteral c | c = chk.getArgument(1) and c.getValue() = "37")
}

private predicate percentCond(Expr cond, Expr val, boolean whenTruePercent) {
  exists(FunctionCall chk | cond = chk and percentCall(chk, val) and whenTruePercent = true)
  or
  exists(NotExpr n, FunctionCall chk |
    cond = n and n.getOperand() = chk and percentCall(chk, val) and whenTruePercent = false
  )
}

private predicate inBranch(Stmt branch, Expr e) {
  branch.getAChild*() = e
}

private predicate exitsBranch(Stmt branch) {
  branch instanceof ReturnStmt or branch instanceof GotoStmt or branch instanceof BreakStmt or branch instanceof ContinueStmt
  or
  exists(Stmt s |
    s = branch.getAChild*() and
    (s instanceof ReturnStmt or s instanceof GotoStmt or s instanceof BreakStmt or s instanceof ContinueStmt)
  )
}

private predicate dominatesIf(IfStmt ifs, Expr sink) {
  bbDominates(ifs.getCondition().getBasicBlock(), sink.getBasicBlock())
  or ifs.getCondition().getBasicBlock() = sink.getBasicBlock()
}

private predicate earlyExitGuard(Expr source, Expr sink) {
  exists(IfStmt ifs, boolean p |
    percentCond(ifs.getCondition(), source, p) and
    dominatesIf(ifs, sink) and
    (
      (p = true and exitsBranch(ifs.getThen()) and not inBranch(ifs.getThen(), sink))
      or
      (p = false and exitsBranch(ifs.getElse()) and not inBranch(ifs.getElse(), sink))
    )
  )
}

private predicate safeBranchGuard(Expr source, Expr sink) {
  exists(IfStmt ifs, boolean p, Stmt safeBranch |
    percentCond(ifs.getCondition(), source, p) and
    dominatesIf(ifs, sink) and
    (
      (p = true and safeBranch = ifs.getElse())
      or
      (p = false and safeBranch = ifs.getThen())
    ) and
    inBranch(safeBranch, sink)
  )
}

private predicate rebindsToSafe(VariableAccess va, Stmt branch) {
  exists(AssignExpr a, VariableAccess lhs, Expr rhs |
    a = branch.getAChild*() and
    lhs = a.getLValue() and
    lhs.getTarget() = va.getTarget() and
    rhs = a.getRValue() and
    safeValue(rhs)
  )
}

private predicate rebindGuard(Expr source, Expr sink) {
  exists(IfStmt ifs, VariableAccess va, Expr chkVal |
    va = source and
    percentCond(ifs.getCondition(), chkVal, true) and
    (
      relatedValue(source, chkVal)
      or
      exists(Expr w | writesTo(va.getTarget(), w) and relatedValue(w, chkVal))
    ) and
    dominatesIf(ifs, sink) and
    rebindsToSafe(va, ifs.getThen()) and
    not inBranch(ifs.getThen(), sink)
  )
}

private predicate guarded(Expr source, Expr sink) {
  earlyExitGuard(source, sink)
  or safeBranchGuard(source, sink)
  or rebindGuard(source, sink)
}

predicate alert(Expr source, Expr sink) {
  site(source, sink, _) and not guarded(source, sink)
}

predicate gap(Expr source, Expr sink) {
  site(source, sink, _) and guarded(source, sink)
}
