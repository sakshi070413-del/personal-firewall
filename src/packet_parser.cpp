#include "packet_parser.h"

#include <cctype>
#include <sstream>

// Network headers store multi-byte numbers in big-endian order.
// This helper combines 2 bytes into a 16-bit integer.
static uint16_t read_u16(const uint8_t* data, int pos) {
    return static_cast<uint16_t>((data[pos] << 8) | data[pos + 1]);
}

static std::string ip_to_str(const uint8_t* data, int pos) {
    return std::to_string(data[pos]) + "." +
           std::to_string(data[pos + 1]) + "." +
           std::to_string(data[pos + 2]) + "." +
           std::to_string(data[pos + 3]);
}

static std::string to_lower_str(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

uint16_t calc_checksum(const uint8_t* data, int length) {
    uint32_t sum = 0;
    int i = 0;
    while (i + 1 < length) {
        sum += read_u16(data, i);
        i += 2;
    }
    if (i < length) {
        sum += static_cast<uint32_t>(data[i] << 8);
    }
    // Fold 32-bit sum down to 16 bits
    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    return static_cast<uint16_t>(~sum & 0xFFFF);
}

// Read the first domain name from a simple DNS query packet
static std::string read_dns_domain(const uint8_t* data, int len) {
    // DNS header is 12 bytes, question name starts at byte 12
    if (len < 13) return "";

    std::string domain;
    int pos = 12;
    while (pos < len) {
        int label_len = data[pos];
        if (label_len == 0) {
            break;
        }
        // Stop if we hit a compression pointer or invalid length
        if (label_len >= 64 || pos + 1 + label_len > len) {
            return "";
        }
        if (!domain.empty()) {
            domain += ".";
        }
        for (int i = 0; i < label_len; i++) {
            char c = static_cast<char>(data[pos + 1 + i]);
            domain += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        }
        pos += 1 + label_len;
    }
    return domain;
}

// Look for a Host: header inside plain HTTP requests
static std::string read_http_host(const uint8_t* data, int len) {
    if (len < 10) return "";
    std::string text(reinterpret_cast<const char*>(data), len);

    bool is_http = (text.find("GET ") == 0 || text.find("POST ") == 0 ||
                    text.find("HEAD ") == 0 || text.find("PUT ") == 0);
    if (!is_http) return "";

    std::istringstream iss(text);
    std::string line;
    while (std::getline(iss, line)) {
        std::string lower = to_lower_str(line);
        if (lower.find("host:") == 0) {
            std::string host = line.substr(5);
            // trim spaces and \r
            while (!host.empty() && (host[0] == ' ' || host[0] == '\t')) host.erase(0, 1);
            while (!host.empty() && (host.back() == '\r' || host.back() == ' ')) host.pop_back();
            // drop optional :port
            size_t colon = host.find(':');
            if (colon != std::string::npos) host = host.substr(0, colon);
            return to_lower_str(host);
        }
    }
    return "";
}

Packet parse_packet(const std::vector<uint8_t>& raw, const std::string& direction) {
    Packet p;
    p.direction = direction;
    p.size = static_cast<int>(raw.size());

    // 1. Ethernet header is 14 bytes (6 dst MAC + 6 src MAC + 2 EtherType)
    if (raw.size() < 14) {
        p.error = "packet too short for Ethernet header";
        return p;
    }

    int offset = 14;
    uint16_t ether_type = read_u16(raw.data(), 12);

    // 0x0800 means IPv4
    if (ether_type != 0x0800) {
        p.protocol = "OTHER";
        p.valid = true;
        return p;
    }

    // 2. IPv4 header is at least 20 bytes
    if (static_cast<int>(raw.size()) < offset + 20) {
        p.error = "packet too short for IPv4 header";
        return p;
    }

    const uint8_t* ip = raw.data() + offset;
    int version = (ip[0] >> 4) & 0x0F;
    int ip_header_len = (ip[0] & 0x0F) * 4;

    if (version != 4 || ip_header_len < 20 || static_cast<int>(raw.size()) < offset + ip_header_len) {
        p.error = "invalid IPv4 header";
        return p;
    }

    // Verify IPv4 header checksum (should equal 0 if valid)
    if (calc_checksum(ip, ip_header_len) != 0) {
        p.bad_checksum = true;
    }

    p.ttl = ip[8];
    uint8_t proto_num = ip[9];
    p.src_ip = ip_to_str(ip, 12);
    p.dst_ip = ip_to_str(ip, 16);

    int l4_offset = offset + ip_header_len;
    int l4_len = static_cast<int>(raw.size()) - l4_offset;
    const uint8_t* l4 = raw.data() + l4_offset;

    // 3. Transport layer (TCP = 6, UDP = 17, ICMP = 1)
    if (proto_num == 6) {
        p.protocol = "TCP";
        if (l4_len < 20) {
            p.error = "packet too short for TCP header";
            return p;
        }
        p.src_port = read_u16(l4, 0);
        p.dst_port = read_u16(l4, 2);

        int tcp_header_len = ((l4[12] >> 4) & 0x0F) * 4;
        if (tcp_header_len < 20 || tcp_header_len > l4_len) {
            p.error = "invalid TCP header length";
            return p;
        }

        uint8_t flags = l4[13];
        p.flag_fin = (flags & 0x01) != 0;
        p.flag_syn = (flags & 0x02) != 0;
        p.flag_rst = (flags & 0x04) != 0;
        p.flag_psh = (flags & 0x08) != 0;
        p.flag_ack = (flags & 0x10) != 0;
        p.flag_urg = (flags & 0x20) != 0;

        int payload_len = l4_len - tcp_header_len;
        if (payload_len > 0) {
            std::string host = read_http_host(l4 + tcp_header_len, payload_len);
            if (!host.empty()) {
                p.app_proto = "HTTP";
                p.domain = host;
            }
        }
        p.valid = true;
    } else if (proto_num == 17) {
        p.protocol = "UDP";
        if (l4_len < 8) {
            p.error = "packet too short for UDP header";
            return p;
        }
        p.src_port = read_u16(l4, 0);
        p.dst_port = read_u16(l4, 2);

        int payload_len = l4_len - 8;
        if ((p.dst_port == 53 || p.src_port == 53) && payload_len >= 12) {
            p.app_proto = "DNS";
            p.domain = read_dns_domain(l4 + 8, payload_len);
        }
        p.valid = true;
    } else if (proto_num == 1) {
        p.protocol = "ICMP";
        if (l4_len < 4) {
            p.error = "packet too short for ICMP header";
            return p;
        }
        p.icmp_type = l4[0];
        p.icmp_code = l4[1];
        p.valid = true;
    } else {
        p.protocol = "OTHER";
        p.valid = true;
    }

    return p;
}

std::string tcp_flags_string(const Packet& p) {
    std::string out;
    auto add = [&](bool on, const std::string& name) {
        if (on) {
            if (!out.empty()) out += ",";
            out += name;
        }
    };
    add(p.flag_syn, "SYN");
    add(p.flag_ack, "ACK");
    add(p.flag_fin, "FIN");
    add(p.flag_rst, "RST");
    add(p.flag_psh, "PSH");
    add(p.flag_urg, "URG");
    return out.empty() ? "NONE" : out;
}

std::string packet_summary(const Packet& p) {
    if (!p.valid) {
        return "BROKEN PACKET (" + p.error + ")";
    }
    std::ostringstream oss;
    oss << p.protocol << " " << p.src_ip;
    if (p.protocol == "TCP" || p.protocol == "UDP") {
        oss << ":" << p.src_port;
    }
    oss << " -> " << p.dst_ip;
    if (p.protocol == "TCP" || p.protocol == "UDP") {
        oss << ":" << p.dst_port;
    }
    if (p.protocol == "TCP") {
        oss << " [" << tcp_flags_string(p) << "]";
    } else if (p.protocol == "ICMP") {
        if (p.icmp_type == 8) oss << " [PING]";
        else if (p.icmp_type == 0) oss << " [PING_REPLY]";
        else oss << " [type=" << p.icmp_type << "]";
    }
    if (!p.app_proto.empty()) {
        oss << " " << p.app_proto;
        if (!p.domain.empty()) {
            oss << "(" << p.domain << ")";
        }
    }
    if (p.bad_checksum) {
        oss << " [BAD_CHECKSUM]";
    }
    return oss.str();
}

// ---------- Helpers below create sample packets for demo/tests ----------

static void write_u16(std::vector<uint8_t>& buf, int val) {
    buf.push_back(static_cast<uint8_t>((val >> 8) & 0xFF));
    buf.push_back(static_cast<uint8_t>(val & 0xFF));
}

static bool write_ip(std::vector<uint8_t>& buf, const std::string& ip) {
    std::istringstream iss(ip);
    std::string part;
    int count = 0;
    while (std::getline(iss, part, '.')) {
        buf.push_back(static_cast<uint8_t>(std::stoi(part)));
        count++;
    }
    return count == 4;
}

static std::vector<uint8_t> wrap_ethernet_ipv4(const std::string& src_ip,
                                               const std::string& dst_ip,
                                               uint8_t proto_num,
                                               const std::vector<uint8_t>& l4,
                                               bool break_checksum) {
    std::vector<uint8_t> frame;
    // Dummy Ethernet header (dst MAC, src MAC, EtherType 0x0800 = IPv4)
    for (int i = 0; i < 6; i++) frame.push_back(0xAA);
    for (int i = 0; i < 6; i++) frame.push_back(0xBB);
    write_u16(frame, 0x0800);

    // 20-byte IPv4 header
    std::vector<uint8_t> ip;
    ip.push_back(0x45); // IPv4, 20-byte header
    ip.push_back(0x00);
    write_u16(ip, 20 + static_cast<int>(l4.size()));
    write_u16(ip, 1234); // id
    write_u16(ip, 0);    // flags/fragment
    ip.push_back(64);    // TTL
    ip.push_back(proto_num);
    write_u16(ip, 0);    // checksum placeholder
    write_ip(ip, src_ip);
    write_ip(ip, dst_ip);

    uint16_t csum = calc_checksum(ip.data(), static_cast<int>(ip.size()));
    if (break_checksum) csum ^= 0xFFFF;
    ip[10] = static_cast<uint8_t>((csum >> 8) & 0xFF);
    ip[11] = static_cast<uint8_t>(csum & 0xFF);

    frame.insert(frame.end(), ip.begin(), ip.end());
    frame.insert(frame.end(), l4.begin(), l4.end());
    return frame;
}

std::vector<uint8_t> make_sample_tcp(const std::string& src_ip, const std::string& dst_ip,
                                     int src_port, int dst_port, uint8_t flags,
                                     const std::string& payload, bool break_checksum) {
    std::vector<uint8_t> tcp;
    write_u16(tcp, src_port);
    write_u16(tcp, dst_port);
    // seq (4 bytes) + ack (4 bytes)
    for (int i = 0; i < 8; i++) tcp.push_back(0);
    tcp.push_back(0x50); // 20-byte TCP header
    tcp.push_back(flags);
    write_u16(tcp, 65535); // window
    write_u16(tcp, 0);     // checksum
    write_u16(tcp, 0);     // urgent pointer
    tcp.insert(tcp.end(), payload.begin(), payload.end());
    return wrap_ethernet_ipv4(src_ip, dst_ip, 6, tcp, break_checksum);
}

std::vector<uint8_t> make_sample_udp(const std::string& src_ip, const std::string& dst_ip,
                                     int src_port, int dst_port,
                                     const std::vector<uint8_t>& payload) {
    std::vector<uint8_t> udp;
    write_u16(udp, src_port);
    write_u16(udp, dst_port);
    write_u16(udp, 8 + static_cast<int>(payload.size()));
    write_u16(udp, 0); // checksum optional in IPv4
    udp.insert(udp.end(), payload.begin(), payload.end());
    return wrap_ethernet_ipv4(src_ip, dst_ip, 17, udp, false);
}

std::vector<uint8_t> make_sample_icmp(const std::string& src_ip, const std::string& dst_ip,
                                      int type, int code) {
    std::vector<uint8_t> icmp;
    icmp.push_back(static_cast<uint8_t>(type));
    icmp.push_back(static_cast<uint8_t>(code));
    write_u16(icmp, 0); // checksum
    write_u16(icmp, 1); // id
    write_u16(icmp, 1); // sequence
    return wrap_ethernet_ipv4(src_ip, dst_ip, 1, icmp, false);
}

std::vector<uint8_t> make_dns_query_bytes(const std::string& domain) {
    std::vector<uint8_t> dns;
    write_u16(dns, 0x1234); // transaction id
    write_u16(dns, 0x0100); // standard query flags
    write_u16(dns, 1);      // 1 question
    write_u16(dns, 0);
    write_u16(dns, 0);
    write_u16(dns, 0);

    size_t pos = 0;
    while (pos < domain.size()) {
        size_t dot = domain.find('.', pos);
        if (dot == std::string::npos) dot = domain.size();
        size_t len = dot - pos;
        dns.push_back(static_cast<uint8_t>(len));
        for (size_t i = pos; i < dot; i++) {
            dns.push_back(static_cast<uint8_t>(domain[i]));
        }
        pos = dot + 1;
    }
    dns.push_back(0); // end of domain name
    write_u16(dns, 1); // type A
    write_u16(dns, 1); // class IN
    return dns;
}
