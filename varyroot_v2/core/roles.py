"""Generic cross-project API semantics; role names are shared with schemas."""
from types import MappingProxyType
from .schemas import ALLOWED_CONTRACT_HOOKS

_GENERIC = {
    'customNullableReturn': ('T f(args)', 'Call result may be absent.'),
    'customAllocCall': ('T *f(size_t n)', 'Call returns owned storage.'),
    'customSafeAllocCall': ('T *f(size_t n)', 'Call returns storage with a checked allocation contract.'),
    'customFreeCall': ('void f(T *p)', 'Call ends storage ownership.'),
    'customReallocCall': ('T *f(T *p, size_t n)', 'Call may replace owned storage.'),
    'customFormatCall': ('f(const char *fmt, args)', 'Argument supplies a formatting template.'),
    'customFormatWrapperParam': ('f(..., const char *fmt, ...)', 'Parameter is forwarded as a formatting template.'),
    'customSafeFormatTransform': ('T f(const char *fmt)', 'Call produces a checked formatting representation.'),
    'customBoundedCopyCall': ('f(dst, src, size_t n)', 'Call copies into storage with a size argument.'),
    'customAllocWriteSink': ('f(T *p, size_t i)', 'Call writes into allocated storage.'),
    'customFixedBufWriteCall': ('f(T *p, size_t i)', 'Call writes into fixed-size storage.'),
    'customStringViewCtor': ('view(source)', 'Call creates a non-owning character view.'),
    'customVecMutateCall': ('f(container, value)', 'Call changes container contents or capacity.'),
}
assert set(_GENERIC) <= ALLOWED_CONTRACT_HOOKS
_QL_SIGNATURES = {
    'customNullableReturn': 'FunctionCall call',
    'customAllocCall': 'FunctionCall call, int sizeIndex',
    'customSafeAllocCall': 'FunctionCall call',
    'customFreeCall': 'FunctionCall call, int argIndex',
    'customReallocCall': 'FunctionCall call, int ptrIndex',
    'customFormatCall': 'FunctionCall call, int fmtIndex',
    'customFormatWrapperParam': 'Parameter p',
    'customSafeFormatTransform': 'FunctionCall call, int srcArgIndex',
    'customBoundedCopyCall': 'FunctionCall call, int dstIndex, int srcIndex, int lenIndex',
    'customAllocWriteSink': 'FunctionCall call, int dstIndex, int lenIndex',
    'customFixedBufWriteCall': 'FunctionCall call, int dstIndex, int lenIndex',
    'customStringViewCtor': 'FunctionCall call, int argIndex',
    'customVecMutateCall': 'FunctionCall call, int argIndex',
}
assert set(_QL_SIGNATURES) == set(_GENERIC)
GENERIC_API_ROLES = MappingProxyType({key: MappingProxyType({'signature': sig, 'description': description, 'ql_signature': _QL_SIGNATURES[key]}) for key, (sig, description) in _GENERIC.items()})


def validate_role_names(roles):
    values = tuple(roles)
    if any(role not in GENERIC_API_ROLES for role in values):
        raise ValueError('unknown_contract_role')
    return values


def get_role_signature(role):
    validate_role_names((role,))
    return GENERIC_API_ROLES[role]['signature']


def get_role_ql_signature(role):
    validate_role_names((role,))
    return GENERIC_API_ROLES[role]['ql_signature']
