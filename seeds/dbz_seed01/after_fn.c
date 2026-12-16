int compute_ratio(int total, int divisor) {
    if (divisor == 0) {
        log_dbz("zero");
        return -1;
    }
    return total / divisor;
}
