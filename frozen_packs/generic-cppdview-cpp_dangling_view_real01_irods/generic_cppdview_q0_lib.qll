import cpp
import generic_cppdview_contract
import semmle.code.cpp.controlflow.Dominance

private predicate userFunction(Function f) {
  exists(File file |
    file = f.getFile() and
    file.getRelativePath() != "" and
    not file.getRelativePath().matches("/usr/%")
  )
}

private predicate sameFunction(Expr a, Expr b) {
  exists(Function f |
    f = a.getEnclosingFunction() and
    f = b.getEnclosingFunction() and
    userFunction(f)
  )
}

private predicate isBasicString(Type t) {
  exists(Class c |
    c = t.getUnderlyingType().getUnspecifiedType().(Class) and
    c.hasQualifiedName("std", "basic_string")
  )
}

private predicate isTemporaryString(Expr e) {
  exists(FunctionCall call |
    e = call and
    not (call instanceof ConstructorCall) and
    not call.getTarget().getName().matches("operator%basic_string_view%") and
    isBasicString(call.getType()) and
    not (call.getType() instanceof ReferenceType)
  )
  or
  exists(ConstructorCall cc |
    e = cc and
    isBasicString(cc.getTarget().getDeclaringType())
  )
}

private predicate isViewOrCStr(Expr e, Expr stringExpr) {
  exists(FunctionCall call |
    e = call and
    call.getQualifier() = stringExpr and
    (
      call.getTarget().getName() in ["c_str", "data"] or
      call.getTarget().getName().matches("operator%basic_string_view%")
    )
  )
}

private predicate tempStringViewSite(Expr source, Expr sink) {
  exists(FunctionCall call |
    isTemporaryString(source) and
    call.getQualifier() = source and
    (
      call.getTarget().getName() in ["c_str", "data"] or
      call.getTarget().getName().matches("operator%basic_string_view%")
    ) and
    sink = call and
    sameFunction(source, sink)
  )
}

private predicate viewBinding(Variable v, Expr viewExpr, Expr stringExpr) {
  exists(Expr init |
    v.getInitializer().getExpr() = init and
    viewExpr = init and
    isViewOrCStr(init, stringExpr)
  )
  or
  exists(Assignment a, VariableAccess lhs, Expr rhs |
    lhs = a.getLValue().(VariableAccess) and
    lhs.getTarget() = v and
    rhs = a.getRValue() and
    viewExpr = rhs and
    isViewOrCStr(rhs, stringExpr)
  )
  or
  exists(FunctionCall call, VariableAccess lhs |
    call.getTarget().getName() = "operator=" and
    lhs = call.getQualifier().(VariableAccess) and
    lhs.getTarget() = v and
    viewExpr = call.getArgument(0) and
    isViewOrCStr(viewExpr, stringExpr)
  )
}

private predicate stringMutation(FunctionCall call, Expr stringExpr) {
  call.getQualifier() = stringExpr and
  call.getTarget().getName() in [
    "append", "assign", "insert", "erase", "replace", "reserve", "resize",
    "clear", "push_back", "pop_back", "operator+=", "operator=", "swap",
    "shrink_to_fit"
  ]
}

private predicate beforeInBlock(Expr before, Expr after) {
  exists(BasicBlock bb, int p1, int p2 |
    bb = before.getBasicBlock() and
    bb = after.getBasicBlock() and
    bb.getNode(p1) = before and
    bb.getNode(p2) = after and
    p1 < p2
  )
}

private predicate reachesBlockFrom(BasicBlock frm, BasicBlock to, Function f) {
  frm.getASuccessor() = to and
  frm.getEnclosingFunction() = f and
  to.getEnclosingFunction() = f
  or
  exists(BasicBlock mid |
    frm.getASuccessor() = mid and
    reachesBlockFrom(mid, to, f)
  )
}

private predicate reachesBlock(BasicBlock a, BasicBlock b) {
  exists(Function f |
    f = a.getEnclosingFunction() and
    f = b.getEnclosingFunction() and
    reachesBlockFrom(a, b, f)
  )
}

private predicate exprReaches(Expr before, Expr after) {
  exists(BasicBlock b1, BasicBlock b2 |
    b1 = before.getBasicBlock() and
    b2 = after.getBasicBlock() and
    (
      b1 = b2 and beforeInBlock(before, after)
      or
      reachesBlock(b1, b2)
    )
  )
}

private predicate mutatedStringViewSite(Expr source, Expr sink) {
  exists(Variable v, Expr stringExpr, Expr viewExpr, VariableAccess read, FunctionCall mut |
    viewBinding(v, viewExpr, stringExpr) and
    stringExpr instanceof VariableAccess and
    source = viewExpr and
    read.getTarget() = v and
    sink = read and
    stringMutation(mut, stringExpr) and
    exprReaches(viewExpr, mut) and
    exprReaches(mut, read) and
    sameFunction(source, sink)
  )
}

private predicate contractViewCtorSite(Expr source, Expr sink) {
  exists(FunctionCall call, int argIndex, Variable v, VariableAccess read |
    customStringViewCtor(call, argIndex) and
    source = call.getArgument(argIndex).getUnconverted() and
    v.getInitializer().getExpr() = source and
    read.getTarget() = v and
    sink = read and
    sameFunction(source, sink)
  )
}

predicate site(Expr source, Expr sink, string slot) {
  tempStringViewSite(source, sink) and slot = "temp_string_view"
  or
  mutatedStringViewSite(source, sink) and slot = "mutated_string_view"
  or
  contractViewCtorSite(source, sink) and slot = "contract_view_ctor"
}

predicate alert(Expr source, Expr sink) {
  site(source, sink, _) and
  (
    site(source, sink, "temp_string_view") or
    site(source, sink, "contract_view_ctor")
  )
}

predicate gap(Expr source, Expr sink) {
  site(source, sink, "mutated_string_view")
}
