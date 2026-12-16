int alloc_items(size_t count) {
    void *buf = malloc(count * 16);
    if (!buf) {
        return -1;
    }
    init_items(buf, count);
    free(buf);
    return 0;
}
