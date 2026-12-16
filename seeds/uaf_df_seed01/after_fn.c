int handle_pkt(int drop) {
    struct pkt *p = alloc_pkt();
    if (!p) { return -1; }
    if (drop) {
        free(p);
        log_drop("dropped");
        return -1;
    }
    int len = p->len;
    free(p);
    return len;
}
