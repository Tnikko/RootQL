import cpp

/** Only project definitions; all helper rules start from a primitive call in this function. */
private predicate projectFunction(Function f) {
  f.hasDefinition() and
  (
    not f instanceof MemberFunction
    or
    f instanceof MemberFunction and
    not f.(MemberFunction).isVirtual() and
    not f.isCompilerGenerated() and
    not f.isFromTemplateInstantiation(_) and
    not f instanceof Constructor and
    not f instanceof Destructor and
    not f instanceof Operator and
    not f.getQualifiedName().matches("std::%") and
    not f.getQualifiedName().matches("__gnu_cxx::%")
  ) and
  f.getDefinition().getFile().getRelativePath() != "" and
  not f.getDefinition().getFile().getRelativePath().matches("/usr/%") and
  not f.getDefinition().getFile().getRelativePath().matches("%/usr/%") and
  (f instanceof MemberFunction or not f.getName() in ["malloc","calloc","realloc","aligned_alloc","free",
                       "strdup","strndup","printf","fprintf","sprintf","snprintf",
                       "vprintf","vfprintf","vsprintf","vsnprintf","memcpy",
                       "memmove","memset","strncpy","read","fgets"])
}

private predicate projectViewCtor(Constructor ctor) {
  ctor.hasDefinition() and
  not ctor.isCompilerGenerated() and
  not ctor.isFromTemplateInstantiation(_) and
  not ctor.getDeclaringType().isFromTemplateInstantiation(_) and
  not ctor.getQualifiedName().matches("std::%") and
  not ctor.getQualifiedName().matches("__gnu_cxx::%") and
  ctor.getQualifiedName().regexpMatch("^[A-Za-z_][A-Za-z0-9_]*(::[A-Za-z_][A-Za-z0-9_]*)*$") and
  ctor.getDefinition().getFile().getRelativePath() != "" and
  not ctor.getDefinition().getFile().getRelativePath().matches("/usr/%") and
  not exists(MemberVariable mv |
    mv.getDeclaringType() = ctor.getDeclaringType() and
    mv.getType().getUnderlyingType().getUnspecifiedType().(Class).hasQualifiedName("std", "basic_string"))
}

private string ctorParamCat(Parameter p) {
  p.getType().getUnderlyingType() instanceof ReferenceType and
  p.getType().getUnderlyingType().(ReferenceType).getBaseType().getUnderlyingType().getUnspecifiedType().(Class).hasQualifiedName("std", "basic_string") and
  result = "strref"
  or
  (p.getType().getUnderlyingType().getUnspecifiedType().(Class).hasQualifiedName("std", "basic_string_view")
   or p.getType().getUnderlyingType().(ReferenceType).getBaseType().getUnderlyingType().getUnspecifiedType().(Class).hasQualifiedName("std", "basic_string_view")) and
  result = "sv"
  or p.getType().getUnderlyingType() instanceof PointerType and result = "ptr"
  or p.getType().getUnderlyingType() instanceof IntegralType and result = "int"
  or not p.getType().getUnderlyingType() instanceof PointerType and
     not p.getType().getUnderlyingType() instanceof IntegralType and
     not p.getType().getUnderlyingType().(ReferenceType).getBaseType().getUnderlyingType().getUnspecifiedType().(Class).hasQualifiedName("std", "basic_string") and
     not p.getType().getUnderlyingType().getUnspecifiedType().(Class).hasQualifiedName("std", "basic_string_view") and
     not p.getType().getUnderlyingType().(ReferenceType).getBaseType().getUnderlyingType().getUnspecifiedType().(Class).hasQualifiedName("std", "basic_string_view") and
     result = "other"
}

private string ctorPsig(Constructor ctor) {
  ctor.getNumberOfParameters() = 0 and result = "void"
  or ctor.getNumberOfParameters() > 0 and
     result = concat(int i | i >= 0 and i < ctor.getNumberOfParameters() |
                     ctorParamCat(ctor.getParameter(i)) order by i, "-")
}

private predicate projectViewBindingCtor(Constructor ctor, Parameter p, FunctionCall fc) {
  projectViewCtor(ctor) and p = ctor.getAParameter() and
  ctorParamCat(p) in ["strref", "sv"] and
  fc.getEnclosingFunction() = ctor and
  fc.getTarget().getName() in ["data", "c_str"] and
  fc.getQualifier().(VariableAccess).getTarget() = p and
  (exists(ConstructorFieldInit cfi |
     cfi.getEnclosingFunction() = ctor and
     cfi.getTarget().getType().getUnderlyingType() instanceof PointerType and
     mentionsParameter(cfi.getExpr(), p))
   or exists(AssignExpr assignment, FieldAccess field |
     assignment.getEnclosingFunction() = ctor and
     field = assignment.getLValue().getUnconverted() and
     field.getTarget().getType().getUnderlyingType() instanceof PointerType and
     mentionsParameter(assignment.getRValue(), p)))
}

bindingset[e, p]
private predicate mentionsParameter(Expr e, Parameter p) {
  e instanceof VariableAccess and e.(VariableAccess).getTarget() = p
  or exists(Expr c1 | c1 = e.getAChild() and c1 instanceof VariableAccess and c1.(VariableAccess).getTarget() = p)
  or exists(Expr c1, Expr c2 | c1 = e.getAChild() and c2 = c1.getAChild() and c2 instanceof VariableAccess and c2.(VariableAccess).getTarget() = p)
  or exists(Expr c1, Expr c2, Expr c3 | c1 = e.getAChild() and c2 = c1.getAChild() and c3 = c2.getAChild() and c3 instanceof VariableAccess and c3.(VariableAccess).getTarget() = p)
  or exists(Expr c1, Expr c2, Expr c3, Expr c4 | c1 = e.getAChild() and c2 = c1.getAChild() and c3 = c2.getAChild() and c4 = c3.getAChild() and c4 instanceof VariableAccess and c4.(VariableAccess).getTarget() = p)
  or exists(Expr c1, Expr c2, Expr c3, Expr c4, Expr c5 | c1 = e.getAChild() and c2 = c1.getAChild() and c3 = c2.getAChild() and c4 = c3.getAChild() and c5 = c4.getAChild() and c5 instanceof VariableAccess and c5.(VariableAccess).getTarget() = p)
  or exists(Expr c1, Expr c2, Expr c3, Expr c4, Expr c5, Expr c6 | c1 = e.getAChild() and c2 = c1.getAChild() and c3 = c2.getAChild() and c4 = c3.getAChild() and c5 = c4.getAChild() and c6 = c5.getAChild() and c6 instanceof VariableAccess and c6.(VariableAccess).getTarget() = p)
}

bindingset[parent]
private predicate safeChild(Expr parent, Expr child) {
  child = parent.getAChild() and
  not parent instanceof FieldAccess and
  not parent instanceof PointerDereferenceExpr and
  not parent instanceof ArrayExpr
}

bindingset[e, p]
private predicate pointerParameter(Expr e, Parameter p) {
  e instanceof VariableAccess and e.(VariableAccess).getTarget() = p
  or exists(Expr c1 | safeChild(e, c1) and c1 instanceof VariableAccess and c1.(VariableAccess).getTarget() = p)
  or exists(Expr c1, Expr c2 | safeChild(e, c1) and safeChild(c1, c2) and c2 instanceof VariableAccess and c2.(VariableAccess).getTarget() = p)
  or exists(Expr c1, Expr c2, Expr c3 | safeChild(e, c1) and safeChild(c1, c2) and safeChild(c2, c3) and c3 instanceof VariableAccess and c3.(VariableAccess).getTarget() = p)
  or exists(Expr c1, Expr c2, Expr c3, Expr c4 | safeChild(e, c1) and safeChild(c1, c2) and safeChild(c2, c3) and safeChild(c3, c4) and c4 instanceof VariableAccess and c4.(VariableAccess).getTarget() = p)
  or exists(Expr c1, Expr c2, Expr c3, Expr c4, Expr c5 | safeChild(e, c1) and safeChild(c1, c2) and safeChild(c2, c3) and safeChild(c3, c4) and safeChild(c4, c5) and c5 instanceof VariableAccess and c5.(VariableAccess).getTarget() = p)
  or exists(Expr c1, Expr c2, Expr c3, Expr c4, Expr c5, Expr c6 | safeChild(e, c1) and safeChild(c1, c2) and safeChild(c2, c3) and safeChild(c3, c4) and safeChild(c4, c5) and safeChild(c5, c6) and c6 instanceof VariableAccess and c6.(VariableAccess).getTarget() = p)
}


private string parameterCategory(Parameter p) {
  p.getType().getUnderlyingType() instanceof PointerType and result = "ptr"
  or p.getType().getUnderlyingType() instanceof IntegralType and result = "int"
  or not p.getType().getUnderlyingType() instanceof PointerType and
     not p.getType().getUnderlyingType() instanceof IntegralType and result = "other"
}

private string parameterSignature(Function f) {
  f.getNumberOfParameters() = 0 and result = "void"
  or f.getNumberOfParameters() > 0 and
     result = concat(int i | i >= 0 and i < f.getNumberOfParameters() |
                     parameterCategory(f.getParameter(i)) order by i, "-")
}

bindingset[f, base]
private string helperFlags(Function f, string base) {
  not f instanceof MemberFunction and result = base
  or f instanceof MemberFunction and
     (base = "" and result = "member,psig=" + parameterSignature(f)
      or base != "" and result = base + ",member,psig=" + parameterSignature(f))
}

private string helperName(Function f) {
  f instanceof MemberFunction and result = f.getQualifiedName()
  or not f instanceof MemberFunction and result = f.getName()
}

private predicate fatalOnOom(Function f) {
  exists(FunctionCall call |
    call.getEnclosingFunction() = f and
    call.getTarget().getName() in ["exit","_exit","abort","err","errx","longjmp"])
}

pragma[noinline]
private predicate hop1Candidate(string kind, Function f, string args,
                            string flags, string witness) {
  // The full definition list is the authority for later name and index validation.
  kind = "defined_symbol" and projectFunction(f) and args = "" and witness = "" and
  (f instanceof MemberFunction and flags = helperFlags(f, "")
   or not f instanceof MemberFunction and f.hasSpecifier("static") and flags = "static"
   or not f instanceof MemberFunction and not f.hasSpecifier("static") and flags = "")
  or
  exists(FunctionCall mc, Parameter p, Type bt |
    projectFunction(f) and
    helperName(f).regexpMatch("^[A-Za-z_][A-Za-z0-9_]*(::[A-Za-z_][A-Za-z0-9_]*)*$") and
    p = f.getAParameter() and
    (bt = p.getType().getUnderlyingType().(ReferenceType).getBaseType()
     or bt = p.getType().getUnderlyingType().(PointerType).getBaseType()) and
    not bt.isConst() and
    bt.getUnderlyingType().getUnspecifiedType().(Class).hasQualifiedName("std", "vector") and
    mc.getEnclosingFunction() = f and
    mc.getTarget().(MemberFunction).getDeclaringType().hasQualifiedName("std", "vector") and
    mc.getTarget().getName() in ["push_back", "emplace_back", "insert", "resize", "reserve", "clear", "assign"] and
    mentionsParameter(mc.getQualifier(), p) and
    kind = "vec_mutator" and args = p.getIndex().toString() and
    flags = helperFlags(f, "") and witness = mc.getTarget().getName()
  )
  or
  exists(FunctionCall call, Parameter p |
    projectFunction(f) and call.getEnclosingFunction() = f and
    p = f.getAParameter() and
    f.getType().getUnderlyingType() instanceof PointerType and
    (call.getTarget().hasName("malloc") and mentionsParameter(call.getArgument(0), p)
     or call.getTarget().hasName("aligned_alloc") and mentionsParameter(call.getArgument(1), p)) and
    p.getType().getUnderlyingType() instanceof IntegralType and
    kind = "allocator" and args = p.getIndex().toString() and
    witness = call.getTarget().getName() and
    (fatalOnOom(f) and flags = helperFlags(f, "oom_fatal")
     or not fatalOnOom(f) and flags = helperFlags(f, ""))
  )
  or
  exists(FunctionCall call, Parameter p |
    projectFunction(f) and call.getEnclosingFunction() = f and
    p = f.getAParameter() and
    call.getTarget().hasName("free") and
    pointerParameter(call.getArgument(0), p) and
    p.getType().getUnderlyingType() instanceof PointerType and
    kind = "free_wrapper" and args = p.getIndex().toString() and witness = "free" and flags = helperFlags(f, "")
  )
  or
  exists(FunctionCall call, Parameter ptr, Parameter size |
    projectFunction(f) and call.getEnclosingFunction() = f and
    f.getType().getUnderlyingType() instanceof PointerType and
    call.getTarget().hasName("realloc") and
    size = f.getAParameter() and
    size.getType().getUnderlyingType() instanceof IntegralType and
    mentionsParameter(call.getArgument(1), size) and
    ptr = f.getAParameter() and
    ptr.getType().getUnderlyingType() instanceof PointerType and
    (pointerParameter(call.getArgument(0), ptr)
     or ptr.getType().toString().matches("%void%") and
        not exists(Parameter other |
          other = f.getAParameter() and other != ptr and
          other.getType().toString().matches("%void%"))) and
    kind = "realloc_wrapper" and
    args = ptr.getIndex().toString() + "," + size.getIndex().toString() and
    witness = "realloc" and
    (fatalOnOom(f) and flags = helperFlags(f, "oom_fatal")
     or not fatalOnOom(f) and flags = helperFlags(f, ""))
  )
  or
  exists(FunctionCall call, Parameter p |
    projectFunction(f) and call.getEnclosingFunction() = f and
    p = f.getAParameter() and
    call.getTarget().getName() in ["vsnprintf","vfprintf","vprintf","vsyslog","vsprintf",
                                   "asprintf","vasprintf"] and
    (call.getTarget().hasName("vsnprintf") and mentionsParameter(call.getArgument(2),p)
     or call.getTarget().hasName("vfprintf") and mentionsParameter(call.getArgument(1),p)
     or call.getTarget().hasName("vprintf") and mentionsParameter(call.getArgument(0),p)
     or call.getTarget().hasName("vsyslog") and mentionsParameter(call.getArgument(1),p)
     or call.getTarget().hasName("vsprintf") and mentionsParameter(call.getArgument(1),p)
     or call.getTarget().getName() in ["asprintf","vasprintf"] and
        mentionsParameter(call.getArgument(1),p)) and
    kind = "format_wrapper" and args = p.getIndex().toString() and
    flags = helperFlags(f, "") and witness = call.getTarget().getName()
  )
  or
  exists(FormatAttribute a, Parameter p |
    projectFunction(f) and a = f.getAnAttribute() and
    p = f.getAParameter() and
    a.getArchetype() in ["printf", "__printf__"] and
    (a.getFormatIndex() = p.getIndex()
     or f instanceof MemberFunction and a.getFormatIndex() = p.getIndex() + 1) and
    kind = "format_wrapper" and args = p.getIndex().toString() and
    flags = helperFlags(f, "") and witness = "format_attribute"
  )
  or
  exists(FunctionCall call, Parameter dst, Parameter src, Parameter len |
    projectFunction(f) and call.getEnclosingFunction() = f and
    call.getTarget().getName() in ["memcpy","memmove"] and
    dst = f.getAParameter() and src = f.getAParameter() and len = f.getAParameter() and
    pointerParameter(call.getArgument(0),dst) and
    mentionsParameter(call.getArgument(1),src) and
    mentionsParameter(call.getArgument(2),len) and
    kind = "bounded_copy" and
    args = dst.getIndex().toString() + "," + src.getIndex().toString() + "," + len.getIndex().toString() and
    flags = helperFlags(f, "") and witness = call.getTarget().getName()
  )
  or
  exists(FunctionCall call, Parameter dst, Parameter len, int dstIndex, int lenIndex |
    projectFunction(f) and call.getEnclosingFunction() = f and
    call.getTarget().getName() in ["memset","strncpy","snprintf","read","fgets"] and
    dst = f.getAParameter() and len = f.getAParameter() and
    (call.getTarget().getName() in ["memset","strncpy"] and dstIndex = 0 and lenIndex = 2
     or call.getTarget().hasName("read") and dstIndex = 1 and lenIndex = 2
     or call.getTarget().hasName("snprintf") and dstIndex = 0 and lenIndex = 1
     or call.getTarget().hasName("fgets") and dstIndex = 0 and lenIndex = 1) and
    pointerParameter(call.getArgument(dstIndex),dst) and
    mentionsParameter(call.getArgument(lenIndex),len) and
    kind = "fixed_write" and
    args = dst.getIndex().toString() + "," + len.getIndex().toString() and
    flags = helperFlags(f, "") and witness = call.getTarget().getName()
  )
  or
  exists(FunctionCall call, Parameter p, int argIndex |
    projectFunction(f) and call.getEnclosingFunction() = f and
    f.getType().getUnderlyingType() instanceof PointerType and
    call.getTarget().getName() in ["calloc","reallocarray"] and
    p = f.getAParameter() and
    p.getType().getUnderlyingType() instanceof IntegralType and
    (call.getTarget().hasName("calloc") and argIndex in [0,1]
     or call.getTarget().hasName("reallocarray") and argIndex in [1,2]) and
    mentionsParameter(call.getArgument(argIndex),p) and
    kind = "safe_allocator" and args = p.getIndex().toString() and
    witness = call.getTarget().getName() and
    (fatalOnOom(f) and flags = helperFlags(f, "oom_fatal,overflow_safe")
     or not fatalOnOom(f) and flags = helperFlags(f, "overflow_safe"))
  )
  or
  exists(NewArrayExpr allocation, ReturnStmt ret, Parameter p |
    projectFunction(f) and f.getType().getUnderlyingType() instanceof PointerType and
    allocation.getEnclosingFunction() = f and ret.getEnclosingFunction() = f and
    ret.getExpr().getUnconverted() = allocation and
    p = f.getAParameter() and
    p.getType().getUnderlyingType() instanceof IntegralType and
    mentionsParameter(allocation.getExtent(), p) and
    kind = "allocator" and args = p.getIndex().toString() and
    witness = "new[]" and
    (allocation.toString().matches("%nothrow%") and flags = helperFlags(f, "")
     or not allocation.toString().matches("%nothrow%") and
        flags = helperFlags(f, "oom_fatal"))
  )
  or
  exists(NewOrNewArrayExpr allocation, ReturnStmt ret |
    projectFunction(f) and f.getType().getUnderlyingType() instanceof PointerType and
    allocation.getEnclosingFunction() = f and ret.getEnclosingFunction() = f and
    ret.getExpr().getUnconverted() = allocation and
    kind = "nullable_resource" and args = "" and witness = "new" and
    (allocation.toString().matches("%nothrow%") and flags = helperFlags(f, "")
     or not allocation.toString().matches("%nothrow%") and
        flags = helperFlags(f, "oom_fatal"))
  )
  or
  exists(DeleteOrDeleteArrayExpr deletion, Parameter p |
    projectFunction(f) and deletion.getEnclosingFunction() = f and
    p = f.getAParameter() and
    pointerParameter(deletion.getExpr(), p) and
    p.getType().getUnderlyingType() instanceof PointerType and
    kind = "free_wrapper" and args = p.getIndex().toString() and
    witness = "delete" and flags = helperFlags(f, "")
  )
  or
  exists(FunctionCall call, ReturnStmt ret |
    projectFunction(f) and f.getType().getUnderlyingType() instanceof PointerType and
    ret.getEnclosingFunction() = f and
    call.getEnclosingFunction() = f and
    ret.getExpr().getUnconverted() = call and
    call.getTarget().getName() in ["malloc","calloc","realloc",
                                   "strdup","strndup","fopen"] and
    kind = "nullable_resource" and args = "" and
    witness = call.getTarget().getName() and
    (fatalOnOom(f) and flags = helperFlags(f, "oom_fatal")
     or not fatalOnOom(f) and flags = helperFlags(f, ""))
  )
  or
  exists(FunctionCall call, ReturnStmt ret, Parameter p, int srcIndex |
    projectFunction(f) and f.getType().getUnderlyingType() instanceof PointerType and
    call.getEnclosingFunction() = f and ret.getEnclosingFunction() = f and
    ret.getExpr().getUnconverted() = call and
    call.getTarget().getName() in ["gettext","dgettext","dcgettext"] and
    (call.getTarget().hasName("gettext") and srcIndex = 0
     or call.getTarget().getName() in ["dgettext","dcgettext"] and srcIndex = 1) and
    p = f.getAParameter() and mentionsParameter(call.getArgument(srcIndex),p) and
    kind = "safe_format_transform" and args = p.getIndex().toString() and
    flags = helperFlags(f, "") and witness = call.getTarget().getName()
  )
}

pragma[noinline]
private predicate hop2Candidate(string kind, Function f, string args,
                                string flags, string witness) {
  exists(Function g, FunctionCall call, Parameter p, Parameter gp,
         string gFlags, string gWitness |
    projectFunction(f) and call.getEnclosingFunction() = f and
    call.getTarget() = g and f != g and
    hop1Candidate(kind, g, gp.getIndex().toString(), gFlags, gWitness) and
    kind in ["allocator","free_wrapper","nullable_resource","format_wrapper"] and
    gp = g.getAParameter() and p = f.getAParameter() and
    pointerParameter(call.getArgument(gp.getIndex()), p) and
    (kind = "free_wrapper" or
     kind in ["allocator","nullable_resource"] and
       exists(ReturnStmt ret | ret.getEnclosingFunction() = f and
         ret.getExpr().getUnconverted() = call) or
     kind = "format_wrapper") and
    not exists(FunctionCall other |
      other.getEnclosingFunction() = f and other != call) and
    args = p.getIndex().toString() and
    ((gFlags.matches("%oom_fatal%") or fatalOnOom(f)) and
        flags = helperFlags(f, "hop2,oom_fatal") or
     not (gFlags.matches("%oom_fatal%") or fatalOnOom(f)) and
        flags = helperFlags(f, "hop2")) and
    witness = "hop2:" + helperName(g) + "->" + gWitness
  )
  or
  exists(Function g, FunctionCall call, ReturnStmt ret,
         string gFlags, string gWitness |
    kind = "nullable_resource" and projectFunction(f) and
    f.getType().getUnderlyingType() instanceof PointerType and
    call.getEnclosingFunction() = f and call.getTarget() = g and f != g and
    hop1Candidate(kind, g, "", gFlags, gWitness) and
    ret.getEnclosingFunction() = f and ret.getExpr().getUnconverted() = call and
    not exists(FunctionCall other |
      other.getEnclosingFunction() = f and other != call) and
    args = "" and
    ((gFlags.matches("%oom_fatal%") or fatalOnOom(f)) and
        flags = helperFlags(f, "hop2,oom_fatal") or
     not (gFlags.matches("%oom_fatal%") or fatalOnOom(f)) and
        flags = helperFlags(f, "hop2")) and
    witness = "hop2:" + helperName(g) + "->" + gWitness
  )
}

private predicate candidate(string kind, Function f, string args,
                            string flags, string witness) {
  hop1Candidate(kind, f, args, flags, witness)
  or hop2Candidate(kind, f, args, flags, witness)
  or
  f instanceof Constructor and
  projectViewCtor(f.(Constructor)) and
  kind = "defined_symbol" and args = "" and
  flags = "ctor,member,psig=" + ctorPsig(f.(Constructor)) and witness = ""
  or
  exists(Parameter p, FunctionCall fc |
    f instanceof Constructor and
    projectViewBindingCtor(f.(Constructor), p, fc) and
    kind = "string_view_ctor" and args = p.getIndex().toString() and
    flags = "ctor,member,psig=" + ctorPsig(f.(Constructor)) and
    witness = fc.getTarget().getName())
}

from string kind, Function f, string args, string flags, string witness
where candidate(kind, f, args, flags, witness)
select kind, helperName(f) as func_name, f.getDefinition().getFile().getRelativePath() as file,
       f.getDefinitionLocation().getStartLine() as line, f.getNumberOfParameters() as num_params,
       args as arg_indices_spec, flags, witness
