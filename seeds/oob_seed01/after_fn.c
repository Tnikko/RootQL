int read_slot(int idx) {
    int table[8];
    fill_table(table, 8);
    if (idx < 0) {
        return -1;
    }
    if (idx >= 8) {
        log_oob("oob");
        return -1;
    }
    return table[idx];
}
