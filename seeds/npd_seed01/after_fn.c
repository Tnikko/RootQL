int parse_hdr(const char *raw) {
    struct hdr *h = alloc_hdr(raw);
    if (!h) {
        log_err("bad");
        return -1;
    }
    return h->len;
}
