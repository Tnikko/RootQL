int process_pkt(std::unique_ptr<Packet> pkt, int transfer) {
    if (transfer) {
        enqueue_packet(std::move(pkt));
    }
    if (!pkt) { log_err("moved"); return -1; }
    return pkt->len;
}
