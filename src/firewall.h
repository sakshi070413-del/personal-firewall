#ifndef FIREWALL_H
#define FIREWALL_H

#include "packet_parser.h"
#include "rules.h"

#include <map>
#include <set>
#include <string>
#include <vector>

struct Stats {
    int total;
    int allowed;
    int dropped;
    int invalid;
    int established;
    int alerts;

    Stats() : total(0), allowed(0), dropped(0), invalid(0), established(0), alerts(0) {}
};

struct Decision {
    std::string action;   // "ALLOW" or "DROP"
    std::string state;    // "NEW", "ESTABLISHED", or "INVALID"
    std::string reason;   // short human-readable explanation
};

class Firewall {
public:
    Firewall(const std::string& log_file = "firewall.log");

    std::vector<Rule> rules;
    std::string default_action;
    Stats stats;
    std::vector<std::string> alerts;

    bool load_policy(const std::string& filename);
    Decision check_packet(const Packet& p, bool print_output = true);
    void print_stats() const;
    void print_connections() const;
    void reset_stats();

private:
    std::string log_filename;

    // Simple connection table: maps "PROTO src:sport -> dst:dport" to state
    std::map<std::string, std::string> connections;

    // Keeps track of unique destination ports hit by each inbound IP
    std::map<std::string, std::set<int>> ports_by_ip;
    std::set<std::string> alerted_scanners;

    // Keeps track of how many SSH SYN attempts each IP has made
    std::map<std::string, int> ssh_attempts;

    void write_log(const std::string& line);
    bool has_invalid_flags(const Packet& p) const;
    std::string make_flow_key(const std::string& proto,
                              const std::string& src_ip, int src_port,
                              const std::string& dst_ip, int dst_port) const;
};

// Simple helpers to read and write classic .pcap files
bool write_demo_pcap(const std::string& filename);
bool read_and_run_pcap(const std::string& filename, Firewall& fw);

// Build a list of sample packets (normal traffic + suspicious traffic)
std::vector<std::pair<std::string, std::vector<uint8_t>>> get_demo_packets();

#endif
