int read_entry(int val, int evict) {
    auto entry = std::make_unique<Entry>(Entry{val});
    Entry *raw = entry.get();
    if (evict) {
        entry.reset();
        return -1;
    }
    return raw->value;
}
