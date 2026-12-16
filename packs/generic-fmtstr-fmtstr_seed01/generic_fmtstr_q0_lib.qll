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

private predicate nonConstantFmt(Expr fmt) {
  not fmt instanceof StringLiteral and
  not exists(StringLiteral sl | DataFlow::localExprFlow(sl, fmt))
}

private predicate siteBase(Expr source, FunctionCall sink, string slot) {
  exists(int idx |
    stdFmtIndex(sink, idx, slot) and source = sink.getArgument(idx)
  )
  or
  exists(int idx |
    slot = "contract_fmt_call" and customFormatCall(sink, idx) and source = sink.getArgument(idx)
  )
}

predicate site(Expr source, FunctionCall sink, string slot) {
  siteBase(source, sink, slot) and
  nonConstantFmt(source) and
  source.getEnclosingFunction() = sink.getEnclosingFunction()
}

private predicate percentCheck(Expr source, IfStmt ifs, FunctionCall chk) {
  chk.getTarget().getName() = "strchr" and
  (source = chk.getArgument(0) or DataFlow::localExprFlow(source, chk.getArgument(0))) and
  exists(CharLiteral c | c = chk.getArgument(1) and c.getValue() = "37") and
  ifs.getCondition().getAChild*() = chk
}

private predicate guardedSource(Expr source, FunctionCall sink) {
  exists(IfStmt ifs, FunctionCall chk |
    percentCheck(source, ifs, chk) and
    exists(ReturnStmt r | r = ifs.getThen().getAChild*()) and
    not sink = ifs.getThen().getAChild*() and
    (
      bbDominates(ifs.getCondition().getBasicBlock(), sink.getBasicBlock())
      or ifs.getCondition().getBasicBlock() = sink.getBasicBlock()
    )
  )
}

predicate alert(Expr source, FunctionCall sink) {
  site(source, sink, _) and not guardedSource(source, sink)
}

predicate gap(Expr source, FunctionCall sink) {
  site(source, sink, _) and guardedSource(source, sink)
}
