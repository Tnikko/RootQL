int read_first_slot(int base, int append_extra) {
    std::vector<int> slots = {base, base + 1};
    int *first = slots.data();
    if (append_extra) {
        slots.push_back(base + 2);
        return -1;
    }
    return *first;
}
