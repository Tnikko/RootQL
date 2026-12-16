import cpp
import generic_uninitptr_contract
import semmle.code.cpp.dataflow.new.DataFlow
import semmle.code.cpp.controlflow.Guards
import semmle.code.cpp.controlflow.Dereferenced
import semmle.code.cpp.controlflow.Dominance
import semmle.code.cpp.controlflow.Nullness

private predicate unevaluated(Expr e) {
  exists(Expr anc | anc.getAChild*() = e and
    (anc instanceof SizeofOperator or anc instanceof AlignofOperator))
}

private predicate qualifyingPtr(LocalVariable v) {
  v.getType().getUnspecifiedType() instanceof PointerType and
  not v.getType().getUnspecifiedType() instanceof FunctionPointerType and
  not v.hasInitializer() and not v.isStatic() and not v.isThreadLocal() and
  not v.hasSpecifier("extern")
}

private predicate qualifyingStruct(LocalVariable v) {
  v.getType().getUnspecifiedType() instanceof Struct and
  not v.getType().getUnspecifiedType() instanceof Union and
  not v.hasInitializer() and not v.isStatic() and not v.isThreadLocal() and
  not v.hasSpecifier("extern")
}

private predicate nullExpr(Expr e) {
  e instanceof NullValue or exists(Literal l | l = e and l.getValue() = "0")
}

private predicate writesVar(AssignExpr a, LocalVariable v) {
  exists(VariableAccess lv | lv = a.getLValue() and lv.getTarget() = v)
}

private predicate addressOfVar(AddressOfExpr ao, LocalVariable v) {
  exists(VariableAccess va | va = ao.getOperand() and va.getTarget() = v)
}

private predicate varKill(Expr kill, LocalVariable v) {
  exists(AssignExpr a | writesVar(a, v) and kill = a)
  or exists(AddressOfExpr ao | addressOfVar(ao, v) and not unevaluated(ao) and kill = ao)
}

private predicate structKill(Expr kill, LocalVariable h) {
  exists(AssignExpr a | exists(VariableAccess lv | lv = a.getLValue() and lv.getTarget() = h) and kill = a)
  or exists(AddressOfExpr ao | addressOfVar(ao, h) and not unevaluated(ao) and kill = ao)
}

private predicate fieldWrite(AssignExpr a, LocalVariable h, Field f) {
  exists(FieldAccess lf | lf = a.getLValue() and lf.getTarget() = f and
    exists(VariableAccess q | q = lf.getQualifier() and q.getTarget() = h))
}

private predicate beforeInBlock(Expr e1, Expr e2) {
  exists(BasicBlock bb, int p1, int p2 |
    bb = e1.getBasicBlock() and bb = e2.getBasicBlock() and
    bb.getNode(p1) = e1.getUnconverted() and bb.getNode(p2) = e2.getUnconverted() and p1 < p2)
}

private predicate reachesBefore(Expr e1, Expr e2) {
  exists(BasicBlock b1, BasicBlock b2 |
    b1 = e1.getBasicBlock() and b2 = e2.getBasicBlock() |
    (b1 != b2 and bbDominates(b1, b2)) or (b1 = b2 and beforeInBlock(e1, e2)))
}

private predicate branchExits(Stmt br) {
  exists(ReturnStmt r | br.getAChild*() = r) or exists(GotoStmt g | br.getAChild*() = g)
}

private predicate branchAssignsOrExits(Stmt br, LocalVariable v) {
  exists(AssignExpr a | br.getAChild*() = a and writesVar(a, v)) or branchExits(br)
}

private predicate branchFieldAssignOrExit(Stmt br, LocalVariable h, Field f) {
  exists(AssignExpr a | br.getAChild*() = a and fieldWrite(a, h, f)) or branchExits(br)
}

private predicate conditionDominates(IfStmt ifs, Expr dst) {
  exists(BasicBlock cb, BasicBlock sb | cb = ifs.getCondition().getBasicBlock() and
    sb = dst.getBasicBlock() and ifs.getEnclosingFunction() = dst.getEnclosingFunction() and
    bbDominates(cb, sb))
}

private predicate bothBranchesInitVar(IfStmt ifs, LocalVariable v, Expr dst) {
  conditionDominates(ifs, dst) and
  branchAssignsOrExits(ifs.getThen(), v) and
  exists(Stmt els | els = ifs.getElse() and branchAssignsOrExits(els, v))
}

private predicate definitelyInitVar(LocalVariable v, Expr dst) {
  exists(Expr kill | varKill(kill, v) and reachesBefore(kill, dst)) or
  exists(IfStmt ifs | bothBranchesInitVar(ifs, v, dst))
}

private predicate initNull(LocalVariable v) {
  exists(Initializer init | init.getDeclaration() = v and nullExpr(init.getExpr()))
}

private predicate nonNullAssign(AssignExpr a, LocalVariable v) {
  writesVar(a, v) and not nullExpr(a.getRValue())
}

private predicate branchNonNullOrExit(Stmt br, LocalVariable v) {
  exists(AssignExpr a | br.getAChild*() = a and nonNullAssign(a, v)) or branchExits(br)
}

private predicate bothBranchesNonNull(IfStmt ifs, LocalVariable v, Expr dst) {
  conditionDominates(ifs, dst) and
  branchNonNullOrExit(ifs.getThen(), v) and
  exists(Stmt els | els = ifs.getElse() and branchNonNullOrExit(els, v))
}

private predicate definitelyNonNull(LocalVariable v, Expr dst) {
  exists(AssignExpr a | nonNullAssign(a, v) and reachesBefore(a, dst)) or
  exists(IfStmt ifs | bothBranchesNonNull(ifs, v, dst))
}

private predicate nullGuarded(LocalVariable v, Expr dst) {
  exists(BasicBlock sb, GuardCondition g, Expr ge |
    sb = dst.getBasicBlock() and
    g.ensuresEq(ge, 0, sb, false) and
    exists(VariableAccess va | DataFlow::localExprFlow(va, ge) and va.getTarget() = v))
}

private predicate nullAccess(Expr src, LocalVariable v) {
  initNull(v) and
  exists(VariableAccess va | va = src and va.getTarget() = v) and
  not definitelyNonNull(v, src) and not nullGuarded(v, src)
}

private predicate uninitVarAccess(Expr src, LocalVariable v) {
  qualifyingPtr(v) and
  exists(VariableAccess va | va = src and va.getTarget() = v) and
  not definitelyInitVar(v, src)
}

private predicate definitelyInitField(LocalVariable h, Field f, Expr dst) {
  exists(AssignExpr a | fieldWrite(a, h, f) and reachesBefore(a, dst)) or
  exists(Expr kill | structKill(kill, h) and reachesBefore(kill, dst)) or
  exists(IfStmt ifs | conditionDominates(ifs, dst) and
    branchFieldAssignOrExit(ifs.getThen(), h, f) and
    exists(Stmt els | els = ifs.getElse() and branchFieldAssignOrExit(els, h, f)))
}

private predicate fieldUninitAccess(Expr src, LocalVariable h, Field f) {
  exists(FieldAccess fa | fa = src and fa.getTarget() = f and
    exists(VariableAccess q | q = fa.getQualifier() and q.getTarget() = h)) and
  qualifyingStruct(h) and
  f.getType().getUnspecifiedType() instanceof PointerType and
  not f.getType().getUnspecifiedType() instanceof FunctionPointerType and
  not definitelyInitField(h, f, src)
}

private predicate uninitAccessSource(Expr src) {
  exists(LocalVariable v | uninitVarAccess(src, v) or nullAccess(src, v)) or
  exists(LocalVariable h, Field f | fieldUninitAccess(src, h, f))
}

private predicate stdArgName(string name) {
  name in ["strlen", "memcpy", "memmove", "memset", "strcpy", "strncpy", "strcmp", "strncmp", "memcmp"]
}

predicate site(Expr source, Expr sink, string slot) {
  uninitAccessSource(source) and
  source.getEnclosingFunction() = sink.getEnclosingFunction() and
  (
    exists(PointerDereferenceExpr pd | sink = pd and source = pd.getOperand() and slot = "std_uninit_deref")
    or exists(PointerFieldAccess pfa | sink = pfa and source = pfa.getQualifier() and slot = "std_uninit_deref")
    or exists(ArrayExpr ae | sink = ae and source = ae.getArrayBase() and
      ae.getArrayBase().getType().getUnspecifiedType() instanceof PointerType and slot = "std_uninit_deref")
    or exists(FunctionCall fc, Function f | sink = fc and f = fc.getTarget() and
      ((f.getName() = "free" and source = fc.getArgument(0) and slot = "std_uninit_free")
       or (f.getName() = "realloc" and source = fc.getArgument(0) and slot = "std_uninit_free")
       or (stdArgName(f.getName()) and exists(int i | source = fc.getArgument(i)) and slot = "std_uninit_arg")
       or (exists(int i | customFreeCall(fc, i) and source = fc.getArgument(i)) and slot = "contract_uninit_free")
       or (exists(int i | customReallocCall(fc, i) and source = fc.getArgument(i)) and slot = "contract_uninit_free")))
  )
}

predicate alert(Expr source, Expr sink) {
  exists(string slot | site(source, sink, slot))
}

predicate gap(Expr source, Expr sink) { 1 = 0 }