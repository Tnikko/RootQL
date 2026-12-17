"""Language-level tool profiles, independent of defect categories."""
from dataclasses import dataclass

CODEQL_C11_API_CARD = (
    "CodeQL 2.27.2 C11. A QLL library contains imports and predicate definitions only. "
    "Export site(Expr, Expr, string), alert(Expr, Expr), gap(Expr, Expr); declare every "
    "other helper private predicate. Restrict user code with f.getFile().getRelativePath() != \"\" "
    "and not f.getFile().getRelativePath().matches(\"/usr/%\"). "
    "Use Function.getType(), PointerDereferenceExpr.getOperand(), BasicBlock.getNode(int pos), "
    "bbDominates(BasicBlock dom, BasicBlock node). Use IntegralType, Literal, and Expr.getParent() (not Element.getParent()). Available imports: "
    "semmle.code.cpp.dataflow.new.DataFlow, semmle.code.cpp.controlflow.Guards, "
    "semmle.code.cpp.controlflow.Dominance, semmle.code.cpp.controlflow.Dereferenced. "
    "Avoid getASuccessor+(), recursive getAChild(), bindingset[ with pragma[noinline], "
    "unbound Expr or BasicBlock parameters across branches, and QL reserved words as variable names."
)
CODEQL_CPP17_API_CARD = (
    "CodeQL 2.27.2 C++17. A QLL library contains imports and predicate definitions only. "
    "Export site(Expr, Expr, string), alert(Expr, Expr), gap(Expr, Expr); declare every "
    "other helper private predicate. Restrict user code with f.getFile().getRelativePath() != \"\" "
    "and not f.getFile().getRelativePath().matches(\"/usr/%\"). "
    "Use Function.getType(), PointerDereferenceExpr.getOperand(), BasicBlock.getNode(int pos), "
    "bbDominates(BasicBlock dom, BasicBlock node). Use IntegralType, Literal, and Expr.getParent() (not Element.getParent()). Import cpp and "
    "semmle.code.cpp.controlflow.Dominance. Use lightweight AST/CFG: "
    "ConstructorCall.getTarget().getDeclaringType(), OverloadedPointerDereferenceExpr.getExpr()/getQualifier(), "
    "getUnderlyingType().getUnspecifiedType(), hasQualifiedName(\"std\", ...). "
    "Do not import heavy C++ IR modules semmle.code.cpp.dataflow.new.DataFlow, "
    "TaintTracking, ir.*, or controlflow.IRGuards. Avoid getASuccessor+(), "
    "recursive getAChild(), bindingset[ with pragma[noinline], unbound Expr or BasicBlock "
    "parameters across branches, and QL reserved words as variable names."
)
CODEQL_API_CARD = CODEQL_C11_API_CARD


@dataclass(frozen=True)
class LanguageProfile:
    language: str
    std: str
    ext: str
    compiler_bin: str
    default_sanitizer_flags: tuple[str, ...]
    probe_sanitizer_profiles: tuple[tuple[str, ...], ...]
    codeql_api_card: str


_COMMON = ('-fsanitize=address,undefined',)
_PROBES = (_COMMON, _COMMON + ('-ftrivial-auto-var-init=pattern',),
           _COMMON + ('-fsanitize=unsigned-integer-overflow',))
_C = LanguageProfile('c', 'c11', '.c', 'clang-18', _COMMON, _PROBES, CODEQL_C11_API_CARD)
_CPP = LanguageProfile('c++', 'c++17', '.cpp', 'clang++-18', _COMMON, _PROBES, CODEQL_CPP17_API_CARD)


def get_language_profile(language, std=None):
    if language in ('c', 'c11'):
        profile = _C
    elif language in ('c++', 'c++17'):
        profile = _CPP
    else:
        raise ValueError('unsupported_language')
    if std is not None and std != profile.std:
        raise ValueError('unsupported_language_standard')
    return profile


def source_ext_for_language(language):
    return get_language_profile(language).ext
