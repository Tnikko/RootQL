"""Dispatch static witness proofs by registered family."""
from . import npd, uaf_df, oob, alloc_ovf, dbz, fmtstr, uninit_ptr, cpp_uam, cpp_ptr_uaf, cpp_dangling_view, cpp_vec_invalid


def get_proof(family):
    if family == "npd":
        return npd
    if family == "uaf_df":
        return uaf_df
    if family == "oob":
        return oob
    if family == "alloc_ovf":
        return alloc_ovf
    if family == "dbz":
        return dbz
    if family == "fmtstr":
        return fmtstr
    if family == "uninit_ptr":
        return uninit_ptr
    if family == "cpp_uam":
        return cpp_uam
    if family == "cpp_ptr_uaf":
        return cpp_ptr_uaf
    if family == "cpp_dangling_view":
        return cpp_dangling_view
    if family == "cpp_vec_invalid":
        return cpp_vec_invalid
    raise ValueError("unsupported_family:" + str(family))
