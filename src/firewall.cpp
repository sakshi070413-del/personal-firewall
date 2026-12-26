#include "firewall.h"

#include <cstdint>
#include <fstream>
#include <iostream>

Firewall::Firewall(const std::string& log_file)
    : default_action("DROP"), log_filename(log_file) {}

bool Firewall::load_policy(const std::string& filename) {
    return load_rules(filename, rules, default_action);
}

void Firewall::write_log(const std::string& line) {
    if (log_filename.empty()) return;
    std::ofstream out(log_filename, std::ios::app);
    if (out.is_open()) {
        out << line << "\n";
    }
}

// Check for weird TCP flag combinations used in scans (NULL, XMAS, SYN+FIN, SYN+RST)
bool Firewall::has_invalid_flags(const Packet& p) const {
    if (p.protocol != "TCP") return false;
    bool no_flags = (!p.flag_syn && !p.flag_ack && !p.flag_fin &&
                     !p.flag_rst && !p.flag_psh && !p.flag_urg);
    if (no_flags) return true;
    if (p.flag_syn && p.flag_fin) return true;
    if (p.flag_syn && p.flag_rst) return true;
    if (p.flag_fin && p.flag_psh && p.flag_urg && !p.flag_syn) return true;
    return false;
}

std::string Firewall::make_flow_key(const std::string& proto,
                                    const std::string& src_ip, int src_port,
                                    const std::string& dst_ip, int dst_port) const {
    return proto + " " + src_ip + ":" + std::to_string(src_port) +
           " -> " + dst_ip + ":" + std::to_string(dst_port);
}

Decision Firewall::check_packet(const Packet& p, bool print_output) {
    Decision d;
    stats.total++;

    // 1. Drop broken or corrupted packets right away
    if (!p.valid || p.bad_checksum) {
        d.action = "DROP";
        d.state = "INVALID";
        d.reason = p.bad_checksum ? "bad IPv4 checksum" : p.error;
        stats.dropped++;
        stats.invalid++;
    }
    // 2. Drop illegal TCP scan flags
    else if (has_invalid_flags(p)) {
        d.action = "DROP";
        d.state = "INVALID";
        d.reason = "suspicious TCP flags (" + tcp_flags_string(p) + ")";
        stats.dropped++;
        stats.invalid++;
    } else {
        // 3. Port scan check for inbound SYN or UDP packets
        if (p.direction == "IN" && ((p.protocol == "TCP" && p.flag_syn && !p.flag_ack) || p.protocol == "UDP")) {
            ports_by_ip[p.src_ip].insert(p.dst_port);
            if (ports_by_ip[p.src_ip].size() >= 5 && alerted_scanners.count(p.src_ip) == 0) {
                alerted_scanners.insert(p.src_ip);
                std::string msg = "[ALERT] Possible port scan from " + p.src_ip +
                                  " (" + std::to_string(ports_by_ip[p.src_ip].size()) + " different ports)";
                alerts.push_back(msg);
                stats.alerts++;
                write_log(msg);
                if (print_output) std::cout << msg << "\n";
            }
        }

        // 4. Check if this packet is a reply to an already allowed connection
        std::string fwd_key = make_flow_key(p.protocol, p.src_ip, p.src_port, p.dst_ip, p.dst_port);
        std::string rev_key = make_flow_key(p.protocol, p.dst_ip, p.dst_port, p.src_ip, p.src_port);

        if (connections.count(rev_key) > 0) {
            connections[rev_key] = "ESTABLISHED";
            d.action = "ALLOW";
            d.state = "ESTABLISHED";
            d.reason = "reply to allowed connection";
            stats.allowed++;
            stats.established++;
        } else if (connections.count(fwd_key) > 0) {
            d.action = "ALLOW";
            d.state = connections[fwd_key];
            d.reason = "existing allowed connection";
            stats.allowed++;
            if (d.state == "ESTABLISHED") stats.established++;
        } else {
            // 5. New connection: check firewall rules top to bottom
            d.state = "NEW";
            int rule_idx = match_rule(p, rules);
            if (rule_idx >= 0) {
                const Rule& matched = rules[rule_idx];
                d.action = matched.action;
                d.reason = "rule #" + std::to_string(rule_idx + 1) +
                           (matched.note.empty() ? "" : " (" + matched.note + ")");
            } else {
                d.action = default_action;
                d.reason = "default action";
            }

            // 6. Simple rate limit on inbound SSH (max 3 attempts per IP)
            if (d.action == "ALLOW" && p.direction == "IN" && p.protocol == "TCP" &&
                p.dst_port == 22 && p.flag_syn && !p.flag_ack) {
                ssh_attempts[p.src_ip]++;
                if (ssh_attempts[p.src_ip] > 3) {
                    d.action = "DROP";
                    d.reason = "SSH rate limit exceeded (>3 attempts)";
                }
            }

            if (d.action == "ALLOW") {
                stats.allowed++;
                // Remember allowed flows so reply packets get through
                if (p.protocol == "TCP" || p.protocol == "UDP" || p.protocol == "ICMP") {
                    connections[fwd_key] = "NEW";
                }
            } else {
                stats.dropped++;
            }
        }
    }

    std::string log_line = "[" + d.action + "] " + p.direction + " " + d.state + " " +
                           packet_summary(p) + " -- " + d.reason;
    write_log(log_line);
    if (print_output) {
        std::cout << log_line << "\n";
    }
    return d;
}

void Firewall::print_stats() const {
    std::cout << "\n--- Summary ---\n"
              << "Total packets : " << stats.total << "\n"
              << "Allowed       : " << stats.allowed << "\n"
              << "Dropped       : " << stats.dropped << "\n"
              << "Invalid       : " << stats.invalid << "\n"
              << "Established   : " << stats.established << "\n"
              << "Alerts        : " << stats.alerts << "\n"
              << "Active flows  : " << connections.size() << "\n";
}

void Firewall::print_connections() const {
    std::cout << "\n--- Tracked Connections (" << connections.size() << ") ---\n";
    if (connections.empty()) {
        std::cout << "(none)\n";
        return;
    }
    for (const auto& entry : connections) {
        std::cout << "  " << entry.first << "  [" << entry.second << "]\n";
    }
}

void Firewall::reset_stats() {
    stats = Stats();
    alerts.clear();
    connections.clear();
    ports_by_ip.clear();
    alerted_scanners.clear();
    ssh_attempts.clear();
}

// ---------- Sample traffic used by demo mode and makepcap ----------

std::vector<std::pair<std::string, std::vector<uint8_t>>> get_demo_packets() {
    std::vector<std::pair<std::string, std::vector<uint8_t>>> pkts;

    std::string me = "192.168.1.10";
    std::string dns = "1.1.1.1";
    std::string site = "93.184.216.34";

    // Normal DNS query + reply (reply is recognized as ESTABLISHED)
    pkts.push_back({"OUT", make_sample_udp(me, dns, 54000, 53, make_dns_query_bytes("example.com"))});
    pkts.push_back({"IN",  make_sample_udp(dns, me, 53, 54000, make_dns_query_bytes("example.com"))});

    // Blocked DNS query to a bad/tracker domain
    pkts.push_back({"OUT", make_sample_udp(me, dns, 54001, 53, make_dns_query_bytes("ads.tracker.badsite"))});

    // Normal outbound HTTPS + reply
    pkts.push_back({"OUT", make_sample_tcp(me, site, 51000, 443, 0x02)});         // SYN
    pkts.push_back({"IN",  make_sample_tcp(site, me, 443, 51000, 0x12)});         // SYN+ACK
    pkts.push_back({"OUT", make_sample_tcp(me, site, 51000, 443, 0x10)});         // ACK

    // Plain HTTP request with Host header
    std::string http = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    pkts.push_back({"OUT", make_sample_tcp(me, site, 51005, 80, 0x18, http)});

    // Blocked inbound traffic from suspicious IP prefix
    pkts.push_back({"IN",  make_sample_tcp("203.0.113.45", me, 44444, 443, 0x02)});

    // Blocked inbound Telnet (port 23)
    pkts.push_back({"IN",  make_sample_tcp("192.168.1.50", me, 50001, 23, 0x02)});

    // Invalid XMAS scan (FIN+PSH+URG)
    pkts.push_back({"IN",  make_sample_tcp("198.51.100.9", me, 40000, 22, 0x29)});

    // Corrupted IPv4 checksum
    pkts.push_back({"IN",  make_sample_tcp("192.168.1.50", me, 40001, 80, 0x02, "", true)});

    // SSH brute-force test (first 3 allowed, next 2 dropped by rate limit)
    for (int i = 0; i < 5; i++) {
        pkts.push_back({"IN", make_sample_tcp("192.0.2.77", me, 42000 + i, 22, 0x02)});
    }

    // Port scan from one IP hitting 6 different ports (triggers alert at port 5)
    int scan_ports[] = {21, 25, 110, 445, 3306, 8080};
    for (int port : scan_ports) {
        pkts.push_back({"IN", make_sample_tcp("198.51.100.20", me, 55000, port, 0x02)});
    }

    // Normal outbound ping
    pkts.push_back({"OUT", make_sample_icmp(me, dns, 8, 0)});

    return pkts;
}

// ---------- Basic .pcap file writer & reader ----------

static void write_le32(std::ofstream& out, uint32_t v) {
    out.write(reinterpret_cast<const char*>(&v), 4);
}
static void write_le16(std::ofstream& out, uint16_t v) {
    out.write(reinterpret_cast<const char*>(&v), 2);
}

bool write_demo_pcap(const std::string& filename) {
    std::ofstream out(filename, std::ios::binary);
    if (!out.is_open()) return false;

    // Standard 24-byte PCAP global header (Ethernet link type = 1)
    write_le32(out, 0xA1B2C3D4);
    write_le16(out, 2);
    write_le16(out, 4);
    write_le32(out, 0);
    write_le32(out, 0);
    write_le32(out, 65535);
    write_le32(out, 1);

    auto pkts = get_demo_packets();
    uint32_t sec = 1700000000;
    for (const auto& item : pkts) {
        const auto& bytes = item.second;
        write_le32(out, sec++);
        write_le32(out, 0);
        write_le32(out, static_cast<uint32_t>(bytes.size()));
        write_le32(out, static_cast<uint32_t>(bytes.size()));
        out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    }
    return true;
}

bool read_and_run_pcap(const std::string& filename, Firewall& fw) {
    std::ifstream in(filename, std::ios::binary);
    if (!in.is_open()) return false;

    uint32_t magic = 0;
    in.read(reinterpret_cast<char*>(&magic), 4);
    if (!in || magic != 0xA1B2C3D4) {
        std::cout << "Error: not a supported little-endian .pcap file.\n";
        return false;
    }
    // Skip remaining 20 bytes of global header
    in.seekg(20, std::ios::cur);

    while (true) {
        uint32_t header[4]; // sec, usec, incl_len, orig_len
        if (!in.read(reinterpret_cast<char*>(header), 16)) break;
        uint32_t len = header[2];
        if (len > 65535) break;

        std::vector<uint8_t> buf(len);
        if (!in.read(reinterpret_cast<char*>(buf.data()), len)) break;

        // Classic .pcap doesn't store direction, so default to IN
        Packet p = parse_packet(buf, "IN");
        fw.check_packet(p, true);
    }
    return true;
}
