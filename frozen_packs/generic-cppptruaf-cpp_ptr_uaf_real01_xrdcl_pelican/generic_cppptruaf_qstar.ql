import cpp
import generic_cppptruaf_qstar_lib

string sourceCallName(Expr source) {
  result = source.(FunctionCall).getTarget().getName()
  or
  not exists(source.(FunctionCall).getTarget()) and result = ""
}

predicate inUnevaluatedContext(Expr e) {
  exists(Expr anc |
    anc.getAChild*() = e and
    (anc instanceof SizeofOperator or anc instanceof AlignofOperator)
  )
}

from Expr source, Expr sink, string slotValue, string kindValue
where site(source, sink, slotValue) and
  not inUnevaluatedContext(sink) and
  (kindValue = "alert" and alert(source, sink) or
   kindValue = "gap" and gap(source, sink))
select sink.getFile().getRelativePath() as path,
  sink.getLocation().getStartLine() as sl,
  sink.getLocation().getStartColumn() as sc,
  sink.getLocation().getEndLine() as el,
  sink.getLocation().getEndColumn() as ec,
  kindValue as kind,
  sourceCallName(source) as source_call,
  slotValue as slot,
  count(Expr s | site(s, sink, _)) as multiplicity,
  sink.getEnclosingFunction().getName() as function,
  source.getLocation().getStartLine() as source_sl,
  source.getLocation().getStartColumn() as source_sc,
  source.getLocation().getEndLine() as source_el,
  source.getLocation().getEndColumn() as source_ec
