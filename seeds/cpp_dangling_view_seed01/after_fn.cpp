int read_header_prefix(int ch, int expand) {
    std::string buf(48, (char)('a' + (ch & 7)));
    std::string_view view = buf;
    if (expand) {
        buf.append(64, 'x');
        return -1;
    }
    return (unsigned char)view[0];
}
