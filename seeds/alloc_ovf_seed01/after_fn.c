int alloc_items(size_t count) {
    if (count > SIZE_MAX / 16) {
        log_ovf("ovf");
        return -1;
    }
    void *buf = malloc(count * 16);
    if (!buf) {
        return -1;
    }
    init_items(buf, count);
    free(buf);
    return 0;
}
