int format_notice(char *out, size_t cap, const char *msg) {
    if (strchr(msg, '%')) {
        log_fmt("percent");
        return -1;
    }
    return snprintf(out, cap, msg);
}
