#ifndef PACKET_PARSER_H
#define PACKET_PARSER_H

#include <cstdint>
#include <string>
#include <vector>

// Holds the decoded information from one network packet
struct Packet {
    std::string direction;   // "IN" or "OUT"
    std::string protocol;    // "TCP", "UDP", "ICMP", or "OTHER"
    std::string src_ip;
    std::string dst_ip;
    int src_port;
    int dst_port;
    int size;                // packet size in bytes
    int ttl;

    // TCP flags
    bool flag_syn;
    bool flag_ack;
    bool flag_fin;
    bool flag_rst;
    bool flag_psh;
    bool flag_urg;

    // ICMP fields
    int icmp_type;
    int icmp_code;

    // Extra info found inside the payload (optional)
    std::string app_proto;   // "DNS", "HTTP", or ""
    std::string domain;      // domain name from DNS query or HTTP Host header

    bool valid;              // false if the packet was too short or broken
    bool bad_checksum;       // true if IPv4 header checksum failed
    std::string error;

    Packet() {
        src_port = 0;
        dst_port = 0;
        size = 0;
        ttl = 0;
        flag_syn = false;
        flag_ack = false;
        flag_fin = false;
        flag_rst = false;
        flag_psh = false;
        flag_urg = false;
        icmp_type = 0;
        icmp_code = 0;
        valid = false;
        bad_checksum = false;
    }
};

// Parse raw Ethernet + IPv4 + TCP/UDP/ICMP bytes into a Packet struct
Packet parse_packet(const std::vector<uint8_t>& raw, const std::string& direction);

// Helper to verify IPv4 header checksum (RFC 1071)
uint16_t calc_checksum(const uint8_t* data, int length);

// Turn TCP flags into a readable string like "SYN,ACK"
std::string tcp_flags_string(const Packet& p);

// One-line summary for printing and logging
std::string packet_summary(const Packet& p);

// Simple helpers to build sample packets for demo mode and testing
std::vector<uint8_t> make_sample_tcp(const std::string& src_ip, const std::string& dst_ip,
                                     int src_port, int dst_port, uint8_t flags,
                                     const std::string& payload = "",
                                     bool break_checksum = false);

std::vector<uint8_t> make_sample_udp(const std::string& src_ip, const std::string& dst_ip,
                                     int src_port, int dst_port,
                                     const std::vector<uint8_t>& payload = {});

std::vector<uint8_t> make_sample_icmp(const std::string& src_ip, const std::string& dst_ip,
                                      int type, int code);

std::vector<uint8_t> make_dns_query_bytes(const std::string& domain);

#endif
