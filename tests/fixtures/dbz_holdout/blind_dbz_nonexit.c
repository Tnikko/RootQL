int eval_dbz_nonexit(int total, int d) {
    int warn = 0; if (d == 0) { warn = 1; } return (total / d) + warn;
}
