import cpp
import generic_allocovf_contract
import semmle.code.cpp.dataflow.new.DataFlow
import semmle.code.cpp.controlflow.Guards
import semmle.code.cpp.controlflow.Dereferenced
import semmle.code.cpp.controlflow.Dominance
import semmle.code.cpp.controlflow.Nullness

private predicate stdAllocSize(FunctionCall call, Expr size) {
  exists(string n | n = call.getTarget().getName() |
    n = "malloc" and size = call.getArgument(0)
    or
    n = "realloc" and size = call.getArgument(1))
}

private predicate customAllocSize(FunctionCall call, Expr size) {
  exists(int idx |
    customAllocCall(call, idx) and
    not customSafeAllocCall(call) and
    size = call.getArgument(idx))
}

private predicate arithInSize(Expr src, Expr size) {
  (src = size or src = size.getAChild*()) and
  (src instanceof MulExpr or src instanceof AddExpr or src instanceof SubExpr)
}

private predicate narrowWidth(Expr e) {
  exists(IntegralType t |
    t = e.getType().getUnspecifiedType() and t.getSize() <= 4)
}

private predicate narrowArith(Expr e) {
  narrowWidth(e)
  or
  exists(MulExpr m |
    e = m and
    narrowWidth(m.getLeftOperand()) and
    narrowWidth(m.getRightOperand()))
  or
  exists(AddExpr a |
    e = a and
    narrowWidth(a.getLeftOperand()) and
    narrowWidth(a.getRightOperand()))
}

private predicate sameValue(Expr a, Expr b) {
  a = b or
  DataFlow::localExprFlow(a, b) or DataFlow::localExprFlow(b, a) or
  exists(Variable v |
    a.(VariableAccess).getTarget() = v and
    b.(VariableAccess).getTarget() = v)
}

private predicate sameConstant(Expr a, Expr b) {
  exists(float av, float bv |
    av = a.getValue().toFloat() and
    bv = b.getValue().toFloat() and
    av = bv)
}

private predicate guardTypeOk(Expr gexpr, Expr src) {
  exists(IntegralType st, IntegralType gt |
    st = src.getUnconverted().getType().getUnspecifiedType() and
    gt = gexpr.getType().getUnspecifiedType() and
    st.isUnsigned() and gt.isUnsigned() and gt.getSize() <= st.getSize())
}

private predicate condRel(IfStmt ifs, RelationalOperation rel, Expr gexpr, Expr thr) {
  rel = ifs.getCondition().getUnconverted() and
  gexpr = rel.getLeftOperand() and
  thr = rel.getRightOperand()
}

private predicate inThenBranch(IfStmt ifs, Expr sink) {
  exists(BasicBlock cb, BasicBlock tb |
    cb = ifs.getCondition().getBasicBlock() and
    tb = ifs.getThen().getBasicBlock() and
    tb != cb and
    bbDominates(tb, sink.getBasicBlock()))
}

private predicate onFalseBranch(IfStmt ifs, Expr sink) {
  bbDominates(ifs.getCondition().getBasicBlock(), sink.getBasicBlock()) and
  not inThenBranch(ifs, sink)
}

private predicate thenExits(IfStmt ifs) {
  exists(ReturnStmt r | r = ifs.getThen().getAChild*())
  or
  exists(GotoStmt g | g = ifs.getThen().getAChild*())
}

private predicate mulConstant(Expr src, Expr opnd, Expr cexpr) {
  exists(MulExpr m |
    src = m and
    (m.getLeftOperand() = cexpr or m.getRightOperand() = cexpr) and
    (opnd = m.getLeftOperand() or opnd = m.getRightOperand()) and
    not opnd = cexpr and
    exists(float cv | cv = cexpr.getValue().toFloat()) and
    not exists(float ov | ov = opnd.getValue().toFloat()))
}

private predicate addConstant(Expr src, Expr opnd, Expr cexpr) {
  exists(AddExpr a |
    src = a and
    (a.getLeftOperand() = cexpr or a.getRightOperand() = cexpr) and
    (opnd = a.getLeftOperand() or opnd = a.getRightOperand()) and
    not opnd = cexpr and
    exists(float cv | cv = cexpr.getValue().toFloat()) and
    not exists(float ov | ov = opnd.getValue().toFloat()))
}

private predicate constantOne(Expr e) {
  exists(float v | v = e.getValue().toFloat() and v = 1.0)
}

private predicate unitMul(Expr src) {
  exists(MulExpr m |
    src = m and
    (constantOne(m.getLeftOperand()) or constantOne(m.getRightOperand())))
}

private predicate guardThresholdMul(Expr thr, Expr cexpr) {
  exists(DivExpr d |
    d = thr.getUnconverted().(DivExpr) and
    sameConstant(cexpr, d.getRightOperand()) and
    exists(float lv | lv = d.getLeftOperand().getValue().toFloat() and lv >= 4294967295.0))
}

private predicate guardThresholdAdd(Expr thr, Expr cexpr) {
  exists(SubExpr s |
    s = thr.getUnconverted().(SubExpr) and
    sameConstant(cexpr, s.getRightOperand()) and
    exists(float lv | lv = s.getLeftOperand().getValue().toFloat() and lv >= 4294967295.0))
}

private predicate safeArithGuard(Expr src, Expr sink) {
  exists(Expr opnd, Expr cexpr, IfStmt ifs, RelationalOperation rel, Expr gexpr, Expr thr |
    (mulConstant(src, opnd, cexpr) or addConstant(src, opnd, cexpr)) and
    condRel(ifs, rel, gexpr, thr) and
    sameValue(gexpr, opnd) and
    guardTypeOk(gexpr, src) and
    (guardThresholdMul(thr, cexpr) or guardThresholdAdd(thr, cexpr)) and
    (((rel instanceof LEExpr or rel instanceof LTExpr) and inThenBranch(ifs, sink))
     or
     ((rel instanceof GTExpr or rel instanceof GEExpr) and onFalseBranch(ifs, sink) and thenExits(ifs))))
}

private predicate safeClamp(Expr src, Expr sink) {
  exists(Expr opnd, Expr cexpr, IfStmt ifs, RelationalOperation rel, Expr gexpr, Expr thr |
    (mulConstant(src, opnd, cexpr) or addConstant(src, opnd, cexpr)) and
    condRel(ifs, rel, gexpr, thr) and
    (rel instanceof GTExpr or rel instanceof GEExpr) and
    guardTypeOk(gexpr, src) and
    exists(AssignExpr a |
      ifs.getThen().getAChild*() = a and
      sameValue(a.getLValue(), gexpr) and
      sameConstant(thr, a.getRValue()) and
      exists(float cv | cv = a.getRValue().getValue().toFloat() and cv <= 65536.0) and
      sameValue(opnd, a.getLValue())) and
    bbDominates(ifs.getCondition().getBasicBlock(), sink.getBasicBlock()))
}

private predicate guarded(Expr source, Expr sink) {
  not narrowArith(source) and
  (safeArithGuard(source, sink) or safeClamp(source, sink))
}

private predicate isStrlenAdd(Expr e) {
  e instanceof AddExpr and
  exists(FunctionCall f |
    f = e.getAChild*() and f.getTarget().getName() = "strlen")
}

private predicate impossibleWideArith(Expr src) {
  exists(Expr opnd, Expr cexpr, IntegralType st |
    st = src.getType().getUnspecifiedType() and
    st.isUnsigned() and
    st.getSize() = 8 and
    (exists(MulExpr m |
       src = m and
       (m.getLeftOperand() = cexpr or m.getRightOperand() = cexpr) and
       (opnd = m.getLeftOperand() or opnd = m.getRightOperand()))
     or
     exists(AddExpr a |
       src = a and
       (a.getLeftOperand() = cexpr or a.getRightOperand() = cexpr) and
       (opnd = a.getLeftOperand() or opnd = a.getRightOperand()))) and
    not opnd = cexpr and
    exists(float cv | cv = cexpr.getValue().toFloat() and cv <= 65536.0) and
    exists(Cast ce, IntegralType ot |
      opnd = ce and
      ot = ce.getExpr().getType().getUnspecifiedType() and
      ot.isUnsigned() and
      ot.getSize() <= 4))
}

predicate site(Expr source, Expr sink, string slot) {
  exists(FunctionCall call, Expr size |
    stdAllocSize(call, size) and
    sink = call and
    arithInSize(source, size) and
    source.getEnclosingFunction() = sink.getEnclosingFunction() and
    not isStrlenAdd(source) and
    not unitMul(source) and
    not exists(float sv | sv = source.getValue().toFloat()) and
    not impossibleWideArith(source) and
    ((source instanceof MulExpr and slot = "std_alloc_mul_ovf")
     or
     (source instanceof AddExpr and slot = "std_alloc_add_ovf")
     or
     ((source instanceof MulExpr or source instanceof AddExpr) and
      narrowArith(source) and slot = "std_alloc_narrow_ovf")))
  or
  exists(FunctionCall call, Expr size |
    customAllocSize(call, size) and
    sink = call and
    arithInSize(source, size) and
    source.getEnclosingFunction() = sink.getEnclosingFunction() and
    not isStrlenAdd(source) and
    not unitMul(source) and
    not exists(float sv | sv = source.getValue().toFloat()) and
    slot = "contract_alloc_ovf")
}

predicate alert(Expr source, Expr sink) {
  site(source, sink, _) and not guarded(source, sink)
}

predicate gap(Expr source, Expr sink) {
  site(source, sink, _) and guarded(source, sink)
}