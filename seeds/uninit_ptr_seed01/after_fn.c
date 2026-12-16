int read_item(int ready) {
    struct item *p;
    if (ready) {
        p = get_item();
    } else {
        log_uninit("missing");
        return -1;
    }
    return p->v;
}
