int eval_oob_guard(int idx) {
    int arr[8] = {1,2,3,4,5,6,7,8};
    if (idx < 0 || idx >= 8) { return -1; }
    return arr[idx];
}
