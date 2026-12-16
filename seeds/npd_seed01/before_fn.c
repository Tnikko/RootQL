int parse_hdr(const char *raw) {
    struct hdr *h = alloc_hdr(raw);
    return h->len;
}
