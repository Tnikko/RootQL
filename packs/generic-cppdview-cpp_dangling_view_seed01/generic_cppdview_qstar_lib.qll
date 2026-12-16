import cpp
import generic_cppdview_contract
import semmle.code.cpp.controlflow.Dominance

private predicate isUserFile(File file) {
  file.getRelativePath() != "" and
  not file.getRelativePath().matches("/usr/%")
}

private Class underlyingClass(Type t) {
  result = t.getUnderlyingType().getUnspecifiedType()
}

private predicate isStdStringClass(Class c) {
  c.hasQualifiedName("std", "basic_string")
}

private predicate isStdStringViewClass(Class c) {
  c.hasQualifiedName("std", "basic_string_view")
}

private predicate ownsStdString(Variable strVar) {
  isStdStringClass(underlyingClass(strVar.getType()))
}

private predicate siteContext(Expr source, Expr sink) {
  exists(Function fun |
    fun = source.getEnclosingFunction() and
    fun = sink.getEnclosingFunction() and
    isUserFile(fun.getFile())
  )
}

private predicate readDirect(Variable viewVar, Expr read) {
  exists(VariableAccess va | va.getTarget() = viewVar |
    exists(OverloadedArrayExpr oa |
      oa.getQualifier().getUnconverted() = va and read = oa)
    or
    exists(OverloadedPointerDereferenceExpr opd |
      opd.getQualifier().getUnconverted() = va and read = opd)
    or
    exists(PointerDereferenceExpr pd |
      pd.getOperand().getUnconverted() = va and read = pd)
    or
    exists(ArrayExpr ae |
      ae.getArrayBase().getUnconverted() = va and read = ae)
  )
}

private predicate readOfRoot(Variable rootVar, Expr read) {
  readDirect(rootVar, read)
}

private predicate ptrInitOrAssign(Expr assignExpr, Variable ptrVar, Expr rhs) {
  ptrVar.getInitializer().getExpr().getUnconverted() = assignExpr and
  rhs = assignExpr
  or
  exists(Assignment asg, VariableAccess va |
    assignExpr = asg and
    asg.getLValue().getUnconverted() = va and
    va.getTarget() = ptrVar and
    rhs = asg.getRValue().getUnconverted()
  )
}

private predicate cstrOrDataCall(FunctionCall mc) {
  mc.getTarget().hasName("c_str") or
  mc.getTarget().hasName("data")
}

private predicate ptrFromStringVar(Variable ptrVar, Variable strVar, Expr assignExpr) {
  exists(FunctionCall mc, Expr rhs, VariableAccess sva |
    ptrInitOrAssign(assignExpr, ptrVar, rhs) and
    rhs = mc and
    cstrOrDataCall(mc) and
    mc.getQualifier().getUnconverted() = sva and
    sva.getTarget() = strVar
  )
}

private predicate tempStringExpr(Expr e) {
  exists(ConstructorCall cc |
    e = cc and
    isStdStringClass(underlyingClass(cc.getTarget().getDeclaringType()))
  )
  or
  exists(FunctionCall fc |
    e = fc and
    not fc instanceof ConstructorCall and
    not fc.getTarget().getName().matches("operator%basic_string_view%") and
    not fc.getType() instanceof ReferenceType and
    isStdStringClass(underlyingClass(fc.getType()))
  )
}

private predicate mutatingMethod(Function fun) {
  fun.hasName("append") or
  fun.hasName("push_back") or
  fun.hasName("insert") or
  fun.hasName("operator+=") or
  fun.hasName("resize") or
  fun.hasName("reserve") or
  fun.hasName("assign") or
  fun.hasName("replace")
}

private predicate tempStringRoot(Expr e) {
  tempStringExpr(e)
  or
  exists(FunctionCall mc |
    e = mc and
    mutatingMethod(mc.getTarget()) and
    tempStringRoot(mc.getQualifier().getUnconverted())
  )
}

private predicate ptrFromTemp(Variable ptrVar, Expr assignExpr) {
  exists(FunctionCall mc, Expr rhs, Expr temp |
    ptrInitOrAssign(assignExpr, ptrVar, rhs) and
    rhs = mc and
    cstrOrDataCall(mc) and
    temp = mc.getQualifier().getUnconverted() and
    tempStringRoot(temp)
  )
}

private predicate viewCreated(Variable viewVar, Variable strVar, Expr creation) {
  exists(FunctionCall fc, VariableAccess va |
    creation = fc and
    fc = viewVar.getInitializer().getExpr().getUnconverted() and
    fc.getTarget().getName().matches("operator%basic_string_view%") and
    va.getTarget() = strVar and
    fc.getQualifier().getUnconverted() = va
  )
  or
  exists(ConstructorCall cc, VariableAccess va |
    creation = cc and
    cc = viewVar.getInitializer().getExpr().getUnconverted() and
    isStdStringViewClass(underlyingClass(cc.getTarget().getDeclaringType())) and
    va.getTarget() = strVar and
    cc.getArgument(0).getUnconverted() = va
  )
  or
  exists(VariableAccess va |
    creation = viewVar.getInitializer().getExpr().getUnconverted() and
    creation = va and
    va.getTarget() = strVar and
    isStdStringViewClass(underlyingClass(viewVar.getType()))
  )
}

private predicate viewFromPtrVar(Variable viewVar, Variable strVar, Expr creation) {
  exists(ConstructorCall cc, VariableAccess pva, Variable ptrVar, Expr ptrAssign |
    creation = cc and
    cc = viewVar.getInitializer().getExpr().getUnconverted() and
    isStdStringViewClass(underlyingClass(cc.getTarget().getDeclaringType())) and
    cc.getArgument(0).getUnconverted() = pva and
    pva.getTarget() = ptrVar and
    ptrFromStringVar(ptrVar, strVar, ptrAssign) and
    exprBefore(ptrAssign, creation)
  )
}

private predicate viewFromCStr(Variable viewVar, Variable strVar, Expr creation) {
  exists(ConstructorCall cc, FunctionCall mc, VariableAccess sva |
    creation = cc and
    cc = viewVar.getInitializer().getExpr().getUnconverted() and
    isStdStringViewClass(underlyingClass(cc.getTarget().getDeclaringType())) and
    cc.getArgument(0).getUnconverted() = mc and
    cstrOrDataCall(mc) and
    mc.getQualifier().getUnconverted() = sva and
    sva.getTarget() = strVar
  )
}

private predicate stringMutation(Expr mutate, Variable strVar) {
  exists(FunctionCall mc, VariableAccess va |
    mutate = mc and
    mutatingMethod(mc.getTarget()) and
    va.getTarget() = strVar and
    mc.getQualifier().getUnconverted() = va
  )
  or
  exists(AssignAddExpr aae, VariableAccess va |
    mutate = aae and
    va.getTarget() = strVar and
    aae.getLValue().getUnconverted() = va
  )
  or
  exists(Assignment asg, VariableAccess va |
    mutate = asg and
    asg.getLValue().getUnconverted() = va and
    va.getTarget() = strVar
  )
  or
  exists(FunctionCall mc, VariableAccess va |
    mutate = mc and
    mc.getTarget().hasName("operator=") and
    mc.getQualifier().getUnconverted() = va and
    va.getTarget() = strVar
  )
}

private predicate reach(BasicBlock a, BasicBlock b, Function fun) {
  a.getEnclosingFunction() = fun and
  b.getEnclosingFunction() = fun and
  (
    b = a.getASuccessor()
    or
    exists(BasicBlock mid |
      mid = a.getASuccessor() and reach(mid, b, fun)
    )
  )
}

private predicate exprBefore(Expr first, Expr second) {
  exists(BasicBlock bb, int p1, int p2 |
    bb = first.getBasicBlock() and
    bb = second.getBasicBlock() and
    bb.getNode(p1) = first and
    bb.getNode(p2) = second and
    p1 < p2
  )
  or
  exists(Function fun, BasicBlock b1, BasicBlock b2 |
    fun = first.getEnclosingFunction() and
    fun = second.getEnclosingFunction() and
    b1 = first.getBasicBlock() and
    b2 = second.getBasicBlock() and
    b1 != b2 and
    reach(b1, b2, fun)
  )
}

private predicate viewRebound(Variable viewVar) {
  exists(Assignment asg, VariableAccess va |
    asg.getLValue().getUnconverted() = va and
    va.getTarget() = viewVar
  )
  or
  exists(FunctionCall mc, VariableAccess va |
    mc.getTarget().hasName("operator=") and
    mc.getQualifier().getUnconverted() = va and
    va.getTarget() = viewVar
  )
}

private predicate inputIsVar(Expr input, Variable strVar) {
  exists(VariableAccess va |
    va = input and va.getTarget() = strVar
  )
}

private predicate stringMutatedBefore(Variable strVar, Expr sink) {
  exists(Expr mutate |
    stringMutation(mutate, strVar) and exprBefore(mutate, sink)
  )
}

private predicate mutatedViewSite(Expr creation, Expr sink, Variable viewVar) {
  exists(Variable strVar, Expr mutate |
    viewCreated(viewVar, strVar, creation) and
    ownsStdString(strVar) and
    readOfRoot(viewVar, sink) and
    stringMutation(mutate, strVar) and
    exprBefore(creation, mutate) and
    exprBefore(mutate, sink)
  )
}

private predicate viewFromPtrMutatedSite(Expr creation, Expr sink, Variable viewVar) {
  exists(Variable strVar, Expr mutate |
    viewFromPtrVar(viewVar, strVar, creation) and
    ownsStdString(strVar) and
    readOfRoot(viewVar, sink) and
    stringMutation(mutate, strVar) and
    exprBefore(creation, mutate) and
    exprBefore(mutate, sink)
  )
  or
  exists(Variable strVar, Expr mutate |
    viewFromCStr(viewVar, strVar, creation) and
    ownsStdString(strVar) and
    readOfRoot(viewVar, sink) and
    stringMutation(mutate, strVar) and
    exprBefore(creation, mutate) and
    exprBefore(mutate, sink)
  )
}

private predicate ptrMutatedStringSite(Variable ptrVar, Expr ptrAssign, Expr sink) {
  exists(Variable strVar, Expr mutate |
    ptrFromStringVar(ptrVar, strVar, ptrAssign) and
    ownsStdString(strVar) and
    readDirect(ptrVar, sink) and
    stringMutation(mutate, strVar) and
    exprBefore(ptrAssign, mutate) and
    exprBefore(mutate, sink)
  )
}

private predicate ptrTempSite(Variable ptrVar, Expr ptrAssign, Expr sink) {
  ptrFromTemp(ptrVar, ptrAssign) and
  readDirect(ptrVar, sink) and
  exprBefore(ptrAssign, sink)
}

private predicate tempViewReturnSite(Expr source, Expr sink, Variable viewVar) {
  exists(FunctionCall fc |
    source = fc and
    fc = viewVar.getInitializer().getExpr().getUnconverted() and
    not fc instanceof ConstructorCall and
    not fc.getTarget().getName().matches("operator%basic_string_view%") and
    not fc.getType() instanceof ReferenceType and
    isStdStringViewClass(underlyingClass(fc.getType())) and
    isUserFile(fc.getTarget().getFile()) and
    readOfRoot(viewVar, sink)
  )
}

private predicate tempViewSite(Expr tmp, Expr sink, Variable viewVar) {
  exists(Expr creation |
    (
      exists(ConstructorCall cc |
        creation = cc and
        cc = viewVar.getInitializer().getExpr().getUnconverted() and
        isStdStringViewClass(underlyingClass(cc.getTarget().getDeclaringType())) and
        tmp = cc.getArgument(0).getUnconverted() and
        tempStringExpr(tmp)
      )
      or
      exists(FunctionCall fc |
        creation = fc and
        fc = viewVar.getInitializer().getExpr().getUnconverted() and
        fc.getTarget().getName().matches("operator%basic_string_view%") and
        tmp = fc.getQualifier().getUnconverted() and
        tempStringExpr(tmp)
      )
    ) and
    readOfRoot(viewVar, sink)
  )
}

private predicate tempPtrSite(Expr tmp, Expr sink, Variable ptrVar) {
  exists(FunctionCall mc |
    mc = ptrVar.getInitializer().getExpr().getUnconverted() and
    (mc.getTarget().hasName("c_str") or mc.getTarget().hasName("data")) and
    tmp = mc.getQualifier().getUnconverted() and
    tempStringExpr(tmp) and
    readDirect(ptrVar, sink)
  )
}

private predicate contractView(Variable viewVar, Expr creation, Expr input) {
  exists(FunctionCall call, int idx |
    creation = call and
    creation = viewVar.getInitializer().getExpr().getUnconverted() and
    customStringViewCtor(call, idx) and
    input = call.getArgument(idx).getUnconverted()
  )
}

predicate site(Expr source, Expr sink, string slot) {
  siteContext(source, sink) and
  (
    exists(Variable viewVar |
      mutatedViewSite(source, sink, viewVar) and
      slot = "mutated_string_view"
    )
    or
    exists(Variable viewVar |
      viewFromPtrMutatedSite(source, sink, viewVar) and
      slot = "mutated_string_view"
    )
    or
    exists(Variable ptrVar, Expr ptrAssign |
      ptrMutatedStringSite(ptrVar, ptrAssign, sink) and
      source = ptrAssign and
      slot = "mutated_string_view"
    )
    or
    exists(Variable viewVar |
      tempViewSite(source, sink, viewVar) and
      slot = "temp_string_view"
    )
    or
    exists(Variable ptrVar |
      tempPtrSite(source, sink, ptrVar) and
      slot = "temp_string_view"
    )
    or
    exists(Variable ptrVar, Expr ptrAssign |
      ptrTempSite(ptrVar, ptrAssign, sink) and
      source = ptrAssign and
      slot = "temp_string_view"
    )
    or
    exists(Variable viewVar |
      tempViewReturnSite(source, sink, viewVar) and
      slot = "temp_string_view"
    )
    or
    exists(Variable viewVar, Expr input |
      contractView(viewVar, source, input) and
      readOfRoot(viewVar, sink) and
      slot = "contract_view_ctor"
    )
  )
}

predicate alert(Expr source, Expr sink) {
  site(source, sink, "temp_string_view")
  or
  exists(Variable viewVar |
    site(source, sink, "mutated_string_view") and
    mutatedViewSite(source, sink, viewVar) and
    not viewRebound(viewVar)
  )
  or
  exists(Variable viewVar |
    site(source, sink, "mutated_string_view") and
    viewFromPtrMutatedSite(source, sink, viewVar) and
    not viewRebound(viewVar)
  )
  or
  exists(Variable ptrVar, Expr ptrAssign |
    site(source, sink, "mutated_string_view") and
    ptrMutatedStringSite(ptrVar, ptrAssign, sink) and
    source = ptrAssign
  )
  or
  exists(Variable viewVar, Expr input |
    site(source, sink, "contract_view_ctor") and
    contractView(viewVar, source, input) and
    not viewRebound(viewVar) and
    (
      tempStringExpr(input)
      or
      exists(Variable strVar |
        ownsStdString(strVar) and
        inputIsVar(input, strVar) and
        stringMutatedBefore(strVar, sink)
      )
    )
  )
}

predicate gap(Expr source, Expr sink) {
  exists(Variable viewVar |
    site(source, sink, "mutated_string_view") and
    mutatedViewSite(source, sink, viewVar) and
    viewRebound(viewVar)
  )
  or
  exists(Variable viewVar |
    site(source, sink, "mutated_string_view") and
    viewFromPtrMutatedSite(source, sink, viewVar) and
    viewRebound(viewVar)
  )
  or
  exists(Variable viewVar, Expr input |
    site(source, sink, "contract_view_ctor") and
    contractView(viewVar, source, input) and
    (
      viewRebound(viewVar)
      or
      exists(Variable strVar |
        ownsStdString(strVar) and
        inputIsVar(input, strVar) and
        not stringMutatedBefore(strVar, sink)
      )
    )
  )
}
