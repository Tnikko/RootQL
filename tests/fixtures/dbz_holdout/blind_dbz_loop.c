int eval_dbz_loop(int total, int n) {
    int sum = 0; for (int i = 1; i <= n; i++) { sum += total / i; } return sum;
}
