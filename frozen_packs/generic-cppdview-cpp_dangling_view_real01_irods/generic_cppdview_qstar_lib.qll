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

private predicate isBasicStringView(Type t) {
  exists(Class c |
    c = t.getUnderlyingType().getUnspecifiedType().(Class) and
    c.hasQualifiedName("std", "basic_string_view")
  )
}

private predicate isStringVar(Variable v) {
  isBasicString(v.getType())
}

private predicate isViewVar(Variable v) {
  isBasicStringView(v.getType())
}

private predicate isPointerVar(Variable v) {
  v.getType().getUnspecifiedType() instanceof PointerType
  or
  v.getType().getUnderlyingType().getUnspecifiedType() instanceof PointerType
}

private predicate isViewOrPointerVar(Variable v) {
  isViewVar(v) or isPointerVar(v)
}

private predicate isStringVarAccess(Expr e) {
  exists(VariableAccess va |
    va = e and
    isStringVar(va.getTarget())
  )
}

private predicate isTemporaryString(Expr e) {
  exists(FunctionCall call |
    e = call and
    not (call instanceof ConstructorCall) and
    not call.getTarget().getName().matches("operator%basic_string_view%") and
    isBasicString(call.getType()) and
    not (call.getType() instanceof ReferenceType) and
    call.getTarget().getFile().getRelativePath() != "" and
    not call.getTarget().getFile().getRelativePath().matches("/usr/%")
  )
  or
  exists(ConstructorCall cc |
    e = cc and
    isBasicString(cc.getTarget().getDeclaringType())
  )
}

private predicate isTempViewCall(FunctionCall call) {
  isBasicStringView(call.getType()) and
  not (call instanceof ConstructorCall) and
  not call.getTarget().getName().matches("operator%basic_string_view%") and
  not (call.getType() instanceof ReferenceType) and
  (
    (call.getTarget().getFile().getRelativePath() != "" and
     not call.getTarget().getFile().getRelativePath().matches("/usr/%"))
    or
    call.getTarget().getName() = "operator()"
  )
}

private predicate viewFromString(Expr viewExpr, Expr stringExpr) {
  exists(ConstructorCall cc |
    viewExpr = cc and
    isBasicStringView(cc.getTarget().getDeclaringType()) and
    cc.getArgument(0) = stringExpr
  )
  or
  exists(FunctionCall call |
    viewExpr = call and
    call.getTarget().getName().matches("operator%basic_string_view%") and
    call.getQualifier() = stringExpr
  )
  or
  exists(FunctionCall call |
    viewExpr = call and
    call.getTarget().getName() in ["c_str", "data"] and
    call.getQualifier() = stringExpr
  )
  or
  (viewExpr = stringExpr and isStringVarAccess(stringExpr))
}

private predicate safeViewExpr(Expr viewExpr) {
  isStringVarAccess(viewExpr)
  or
  exists(ConstructorCall cc |
    viewExpr = cc and
    isBasicStringView(cc.getTarget().getDeclaringType()) and
    isStringVarAccess(cc.getArgument(0))
  )
  or
  exists(FunctionCall call |
    viewExpr = call and
    call.getTarget().getName() in ["c_str", "data"] and
    isStringVarAccess(call.getQualifier())
  )
  or
  exists(FunctionCall call |
    viewExpr = call and
    call.getTarget().getName().matches("operator%basic_string_view%") and
    isStringVarAccess(call.getQualifier())
  )
}

private predicate directTempView(Expr viewExpr, Expr tempExpr) {
  exists(FunctionCall call |
    viewExpr = call and
    call.getTarget().getName() in ["c_str", "data"] and
    call.getQualifier() = tempExpr and
    isTemporaryString(tempExpr)
  )
  or
  exists(FunctionCall call |
    viewExpr = call and
    call.getTarget().getName().matches("operator%basic_string_view%") and
    call.getQualifier() = tempExpr and
    isTemporaryString(tempExpr)
  )
  or
  exists(ConstructorCall cc |
    viewExpr = cc and
    isBasicStringView(cc.getTarget().getDeclaringType()) and
    cc.getArgument(0) = tempExpr and
    isTemporaryString(tempExpr)
  )
  or
  (viewExpr = tempExpr and isTemporaryString(tempExpr))
  or
  exists(FunctionCall call |
    viewExpr = call and
    isTempViewCall(call) and
    tempExpr = call
  )
}

private predicate tempViewSource(Expr viewExpr, Expr tempExpr) {
  directTempView(viewExpr, tempExpr)
  or
  exists(ConditionalExpr cond |
    viewExpr = cond and
    (
      tempViewSource(cond.getThen(), tempExpr)
      or
      tempViewSource(cond.getElse(), tempExpr)
    )
  )
}

private predicate bindingEvent(Variable v, Expr rhs) {
  exists(Expr init |
    v.getInitializer().getExpr() = init and
    rhs = init
  )
  or
  exists(Assignment a, VariableAccess lhs |
    lhs = a.getLValue().(VariableAccess) and
    lhs.getTarget() = v and
    rhs = a.getRValue()
  )
  or
  exists(FunctionCall call, VariableAccess lhs |
    call.getTarget().getName() = "operator=" and
    lhs = call.getQualifier().(VariableAccess) and
    lhs.getTarget() = v and
    rhs = call.getArgument(0)
  )
}

private predicate stringMutation(Expr mut, Expr ownerExpr) {
  exists(Variable owner, VariableAccess ownerVa |
    ownerExpr = ownerVa and
    ownerVa.getTarget() = owner and
    (
      exists(Assignment a, VariableAccess lhs |
        mut = a and
        lhs = a.getLValue().(VariableAccess) and
        lhs.getTarget() = owner
      )
      or
      exists(FunctionCall call, VariableAccess q |
        mut = call and
        q = call.getQualifier().(VariableAccess) and
        q.getTarget() = owner and
        call.getTarget().getName() in [
          "append", "assign", "insert", "erase", "replace", "reserve", "resize",
          "clear", "push_back", "pop_back", "operator+=", "operator=", "swap",
          "shrink_to_fit"
        ]
      )
    )
  )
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

private predicate viewReadSink(Expr sink, Variable v) {
  exists(OverloadedArrayExpr oa, VariableAccess va |
    sink = oa and
    va = oa.getQualifier() and
    va.getTarget() = v
  )
  or
  exists(PointerDereferenceExpr pd, VariableAccess va |
    sink = pd and
    va = pd.getOperand() and
    va.getTarget() = v
  )
}

private predicate isEmptyViewExpr(Expr e) {
  exists(ConstructorCall cc |
    e = cc and
    isBasicStringView(cc.getTarget().getDeclaringType()) and
    not exists(cc.getArgument(0))
  )
}

private predicate safeRebindBetween(Variable v, Expr before, Expr sink) {
  exists(Expr rebind |
    bindingEvent(v, rebind) and
    safeViewExpr(rebind) and
    exprReaches(rebind, sink) and
    (
      beforeInBlock(before, rebind)
      or
      exists(BasicBlock rb, BasicBlock sb |
        rb = rebind.getBasicBlock() and
        sb = sink.getBasicBlock() and
        exprReaches(before, rebind) and
        (
          (not (rb = sb) and bbDominates(rb, sb))
          or
          (rb = sb and beforeInBlock(rebind, sink))
        )
      )
    )
  )
}

private predicate emptyViewSite(Expr source, Expr sink) {
  exists(Variable v, Expr rhs |
    bindingEvent(v, rhs) and
    isViewVar(v) and
    isEmptyViewExpr(rhs) and
    viewReadSink(sink, v) and
    exprReaches(rhs, sink) and
    not safeRebindBetween(v, rhs, sink) and
    source = rhs and
    sameFunction(source, sink)
  )
}

private predicate tempStringViewSite(Expr source, Expr sink) {
  exists(Variable v, Expr rhs |
    bindingEvent(v, rhs) and
    isViewOrPointerVar(v) and
    tempViewSource(rhs, source) and
    viewReadSink(sink, v) and
    exprReaches(rhs, sink) and
    not safeRebindBetween(v, rhs, sink) and
    sameFunction(source, sink)
  )
  or
  emptyViewSite(source, sink)
}

private predicate mutatedStringViewSite(Expr source, Expr sink) {
  exists(Variable v, Expr bindRhs, Expr ownerExpr, Expr mut |
    bindingEvent(v, bindRhs) and
    isViewOrPointerVar(v) and
    viewFromString(bindRhs, ownerExpr) and
    isStringVarAccess(ownerExpr) and
    stringMutation(mut, ownerExpr) and
    exprReaches(bindRhs, mut) and
    exprReaches(mut, sink) and
    viewReadSink(sink, v) and
    not safeRebindBetween(v, mut, sink) and
    source = bindRhs and
    sameFunction(source, sink)
  )
}

private predicate contractViewCtorSite(Expr source, Expr sink) {
  exists(FunctionCall call, int argIndex, Variable v, VariableAccess read |
    customStringViewCtor(call, argIndex) and
    source = call.getArgument(argIndex).getUnconverted() and
    bindingEvent(v, call) and
    read.getTarget() = v and
    sink = read and
    exprReaches(call, read) and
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
  site(source, sink, _)
}

predicate gap(Expr source, Expr sink) {
  site(source, sink, "mutated_string_view")
}
