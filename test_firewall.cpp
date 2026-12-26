#include "src/firewall.h"

#include <cassert>
#include <cstdio>
#include <iostream>

// Simple tests to make sure packet parsing, rules, and alerts work
int main() {
    // 1. Test TCP parsing
    auto tcp_bytes = make_sample_tcp("192.168.1.10", "93.184.216.34", 51000, 443, 0x02);
    Packet p_tcp = parse_packet(tcp_bytes, "OUT");
    assert(p_tcp.valid);
    assert(p_tcp.protocol == "TCP");
    assert(p_tcp.src_ip == "192.168.1.10");
    assert(p_tcp.dst_port == 443);
    assert(p_tcp.flag_syn && !p_tcp.flag_ack);

    // 2. Test HTTP Host header extraction
    auto http_bytes = make_sample_tcp("192.168.1.10", "93.184.216.34", 51005, 80, 0x18,
                                      "GET / HTTP/1.1\r\nHost: Example.COM\r\n\r\n");
    Packet p_http = parse_packet(http_bytes, "OUT");
    assert(p_http.valid);
    assert(p_http.app_proto == "HTTP");
    assert(p_http.domain == "example.com");

    // 3. Test DNS domain extraction
    auto dns_bytes = make_sample_udp("192.168.1.10", "1.1.1.1", 54000, 53,
                                     make_dns_query_bytes("ads.tracker.badsite"));
    Packet p_dns = parse_packet(dns_bytes, "OUT");
    assert(p_dns.valid);
    assert(p_dns.app_proto == "DNS");
    assert(p_dns.domain == "ads.tracker.badsite");

    // 4. Test bad IPv4 checksum detection
    auto bad_bytes = make_sample_tcp("10.0.0.1", "10.0.0.2", 1234, 80, 0x02, "", true);
    Packet p_bad = parse_packet(bad_bytes, "IN");
    assert(p_bad.bad_checksum);

    // 5. Test truncated packet safety
    std::vector<uint8_t> tiny = {1, 2, 3};
    Packet p_tiny = parse_packet(tiny, "IN");
    assert(!p_tiny.valid);

    // 6. Test firewall rules, connection tracking, rate limit, and port scan alert
    Firewall fw(""); // empty log path so tests don't clutter firewall.log
    assert(fw.load_policy("rules.txt"));

    // Tracker domain should be dropped
    assert(fw.check_packet(p_dns, false).action == "DROP");

    // Outbound HTTPS allowed, and reply automatically allowed as ESTABLISHED
    assert(fw.check_packet(p_tcp, false).action == "ALLOW");
    auto reply_bytes = make_sample_tcp("93.184.216.34", "192.168.1.10", 443, 51000, 0x12);
    Decision d_reply = fw.check_packet(parse_packet(reply_bytes, "IN"), false);
    assert(d_reply.action == "ALLOW");
    assert(d_reply.state == "ESTABLISHED");

    // XMAS scan flags should be dropped as INVALID
    auto xmas = make_sample_tcp("198.51.100.9", "192.168.1.10", 40000, 22, 0x29);
    Decision d_xmas = fw.check_packet(parse_packet(xmas, "IN"), false);
    assert(d_xmas.action == "DROP");
    assert(d_xmas.state == "INVALID");

    // SSH rate limit: first 3 allowed, 4th dropped
    for (int i = 0; i < 3; i++) {
        auto ssh = make_sample_tcp("192.0.2.77", "192.168.1.10", 42000 + i, 22, 0x02);
        assert(fw.check_packet(parse_packet(ssh, "IN"), false).action == "ALLOW");
    }
    auto ssh4 = make_sample_tcp("192.0.2.77", "192.168.1.10", 42003, 22, 0x02);
    assert(fw.check_packet(parse_packet(ssh4, "IN"), false).action == "DROP");

    // Port scan alert after 5 unique inbound ports
    int ports[] = {21, 25, 110, 445, 3306};
    for (int port : ports) {
        auto scan = make_sample_tcp("198.51.100.20", "192.168.1.10", 55000, port, 0x02);
        fw.check_packet(parse_packet(scan, "IN"), false);
    }
    assert(fw.stats.alerts >= 1);

    // 7. Test PCAP write and read round-trip
    assert(write_demo_pcap("tmp_test.pcap"));
    Firewall fw2("");
    assert(fw2.load_policy("rules.txt"));
    assert(read_and_run_pcap("tmp_test.pcap", fw2));
    assert(fw2.stats.total == static_cast<int>(get_demo_packets().size()));
    std::remove("tmp_test.pcap");

    std::cout << "All tests passed!\n";
    return 0;
}
