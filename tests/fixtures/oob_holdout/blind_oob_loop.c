int eval_oob_loop(int n) {
    int arr[8] = {1,2,3,4,5,6,7,8};
    int sum = 0;
    for (int i = 0; i < 8 && i < n; i++) { sum += arr[i]; }
    return sum;
}
