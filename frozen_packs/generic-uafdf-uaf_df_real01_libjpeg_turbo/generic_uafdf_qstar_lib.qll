/**
 * Stale-pointer analysis: use-after-free and double-free after standard
 * free/realloc and after the customFreeCall/customReallocCall contract hooks.
 *
 * Root cause modeled: a release call (free/realloc/custom hook) frees the
 * block reached through its pointer argument; any later dereference, library
 * pointer argument, or second release on a path that never rebinds the
 * pointer (nor an unmodified alias of it) is a stale-pointer defect.
 */

import cpp
import generic_uafdf_contract
import semmle.code.cpp.dataflow.new.DataFlow
import semmle.code.cpp.controlflow.Guards
import semmle.code.cpp.controlflow.Dereferenced
import semmle.code.cpp.controlflow.Dominance
import semmle.code.cpp.controlflow.Nullness

/** A call that releases the allocation reachable through argument `idx`. */
private predicate releaseCall(FunctionCall fc, int idx, string kind) {
  fc.getTarget().hasGlobalName("free") and idx = 0 and kind = "std"
  or
  fc.getTarget().hasGlobalName("realloc") and idx = 0 and kind = "std"
  or
  exists(int i | customFreeCall(fc, i) and idx = i and kind = "contract")
  or
  exists(int i | customReallocCall(fc, i) and idx = i and kind = "contract")
}

/** The pointer expression whose block is released. */
private predicate releaseSrc(Expr src, string kind) {
  exists(FunctionCall fc, int idx |
    releaseCall(fc, idx, kind) and src = fc.getArgument(idx)
  )
}

/** The variable read by `src`, when `src` is a plain variable access. */
private predicate srcVar(Expr src, Variable v) {
  exists(VariableAccess va | va = src.getUnconverted() and va.getTarget() = v)
}

/** The variable read by `e`, when `e` is a plain variable access. */
private predicate exprVar(Expr e, Variable v) {
  exists(VariableAccess va | va = e.getUnconverted() and va.getTarget() = v)
}

/** `e` is a write (assignment or initializer) into variable `w`. */
private predicate writeOf(Variable w, Expr e) {
  exists(AssignExpr a, VariableAccess va |
    a = e and va = a.getLValue().getUnconverted() and va.getTarget() = w
  )
  or
  exists(Initializer init | init.getDeclaration() = w and init.getExpr() = e)
}

/** `e` writes a fresh value into `v`. */
private predicate killOf(Expr e, Variable v) {
  writeOf(v, e)
}

/** `b` redefines `v`, cutting the stale value on every path through `b`. */
private predicate blockKillsVar(BasicBlock b, Variable v) {
  exists(AssignExpr a |
    b = a.getBasicBlock() and
    a.getLValue().getUnconverted().(VariableAccess).getTarget() = v
  )
  or
  exists(Initializer init |
    init.getDeclaration() = v and b = init.getExpr().getBasicBlock()
  )
}

private predicate killedAt(BasicBlock b, Expr src) {
  exists(Variable v | srcVar(src, v) and blockKillsVar(b, v))
}

/** The released variable is redefined after the release inside its own block. */
private predicate killInSrcBlock(Expr src) {
  exists(Variable v, BasicBlock b, int p1, int p2, Expr killer |
    srcVar(src, v) and
    b = src.getBasicBlock() and
    b.getNode(p1) = src.getUnconverted() and
    b.getNode(p2) = killer.getUnconverted() and
    p1 < p2 and
    killOf(killer, v)
  )
}

/** The released variable is redefined between two expressions of one block. */
private predicate killBetween(Expr src, Expr sink) {
  exists(Variable v, BasicBlock b, int p1, int p2, int pk, Expr killer |
    srcVar(src, v) and
    b = src.getBasicBlock() and
    b = sink.getBasicBlock() and
    b.getNode(p1) = src.getUnconverted() and
    b.getNode(p2) = sink.getUnconverted() and
    b.getNode(pk) = killer.getUnconverted() and
    p1 < pk and pk < p2 and
    killOf(killer, v)
  )
}

/** `to` is reachable from the release of `src` without rebinding the pointer. */
private predicate reachLive(Expr src, BasicBlock to) {
  releaseSrc(src, _) and
  to = src.getBasicBlock() and
  not killInSrcBlock(src)
  or
  exists(BasicBlock mid |
    reachLive(src, mid) and
    mid.getASuccessor() = to and
    not killedAt(to, src)
  )
}

/** `sink` is evaluated on a still-stale path that starts at the release of `src`. */
private predicate afterRelease(Expr src, Expr sink) {
  src.getEnclosingFunction() = sink.getEnclosingFunction() and
  src != sink and
  (
    (
      exists(BasicBlock b, int p1, int p2 |
        b = src.getBasicBlock() and
        b = sink.getBasicBlock() and
        b.getNode(p1) = src.getUnconverted() and
        b.getNode(p2) = sink.getUnconverted() and
        p1 < p2
      ) and
      not killBetween(src, sink)
    )
    or
    exists(BasicBlock b2 |
      b2 = sink.getBasicBlock() and
      b2 != src.getBasicBlock() and
      reachLive(src, b2)
    )
  )
}

/**
 * `w` is a read-only alias of `v`: every write into `w` copies `v` itself, so
 * a release of `v` also invalidates the block reachable from `w`.
 */
private predicate aliasVar(Variable w, Variable v) {
  w != v and
  exists(Expr e | writeOf(w, e) and exprVar(e, v)) and
  forall(Expr e | writeOf(w, e) | exprVar(e, v))
}

/** `sink` reads the same pointer value that `source` released (directly or via alias). */
private predicate sameOrAlias(Expr source, Expr sink) {
  exists(Variable v | srcVar(source, v) and exprVar(sink, v))
  or
  exists(Variable v, Variable w |
    srcVar(source, v) and exprVar(sink, w) and aliasVar(w, v)
  )
}

/** Expression whose value is read through as a pointer. */
private predicate derefOperand(Expr e) {
  exists(PointerDereferenceExpr pde | pde.getOperand() = e)
  or
  exists(PointerFieldAccess pfa | pfa.getQualifier() = e)
  or
  exists(ArrayExpr ae | ae.getArrayBase() = e)
}

/** Stale pointer handed to a library routine that consumes it. */
private predicate libPointerArg(Expr e) {
  exists(FunctionCall fc, int i |
    e = fc.getArgument(i) and
    not releaseCall(fc, i, _) and
    exists(fc.getTarget()) and
    not exists(fc.getTarget().getDefinition()) and
    e.getType().getUnspecifiedType() instanceof PointerType
  )
}

/** Second release of the same block. */
private predicate releasedArg(Expr e) {
  exists(FunctionCall fc, int i |
    e = fc.getArgument(i) and releaseCall(fc, i, _)
  )
}

predicate site(Expr source, Expr sink, string slot) {
  exists(string kind |
    releaseSrc(source, kind) and
    afterRelease(source, sink) and
    (DataFlow::localExprFlow(source, sink) or sameOrAlias(source, sink)) and
    (
      kind = "std" and
      (
        (slot = "std_uaf_deref" and derefOperand(sink))
        or
        (slot = "std_uaf_arg" and libPointerArg(sink))
        or
        (slot = "std_double_free" and releasedArg(sink))
      )
      or
      kind = "contract" and
      (
        (slot = "contract_uaf_deref" and derefOperand(sink))
        or
        (slot = "contract_uaf_arg" and libPointerArg(sink))
        or
        (slot = "contract_double_free" and releasedArg(sink))
      )
    )
  )
}

/** The released pointer (or its read-only alias) is known null at the sink block. */
private predicate nullAtSink(Expr source, Expr sink) {
  exists(GuardCondition g, Expr e |
    (DataFlow::localExprFlow(source, e) or sameOrAlias(source, e)) and
    g.ensuresEq(e, 0, sink.getBasicBlock(), true)
  )
}

predicate alert(Expr source, Expr sink) {
  site(source, sink, _) and
  not nullAtSink(source, sink)
}

predicate gap(Expr source, Expr sink) {
  site(source, sink, _) and
  nullAtSink(source, sink)
}
