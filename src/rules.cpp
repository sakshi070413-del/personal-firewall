#include "rules.h"

#include <cctype>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>

static std::string to_upper(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    }
    return s;
}

static std::string to_lower(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

// Match an exact IP ("10.0.0.1"), wildcard prefix ("203.0.113.*"), or "ANY"
static bool ip_matches(const std::string& rule_ip, const std::string& pkt_ip) {
    if (rule_ip == "ANY" || rule_ip == "*") return true;
    if (rule_ip.back() == '*') {
        std::string prefix = rule_ip.substr(0, rule_ip.size() - 1);
        return pkt_ip.find(prefix) == 0;
    }
    return rule_ip == pkt_ip;
}

// Match domain name (exact or subdomain, e.g. api.bad.com matches bad.com)
static bool domain_matches(const std::string& rule_domain, const std::string& pkt_domain) {
    if (rule_domain.empty() || rule_domain == "-") return true;
    if (pkt_domain.empty()) return false;

    std::string r = to_lower(rule_domain);
    std::string d = to_lower(pkt_domain);
    if (d == r) return true;
    if (d.size() > r.size()) {
        size_t pos = d.size() - r.size();
        if (d.substr(pos) == r && d[pos - 1] == '.') return true;
    }
    return false;
}

bool load_rules(const std::string& filename, std::vector<Rule>& rules, std::string& default_action) {
    std::ifstream file(filename);
    if (!file.is_open()) {
        return false;
    }

    rules.clear();
    default_action = "DROP";

    std::string line;
    while (std::getline(file, line)) {
        // Ignore blank lines and comments starting with #
        if (line.empty() || line[0] == '#') continue;

        std::istringstream iss(line);
        std::string first;
        iss >> first;
        if (first.empty() || first[0] == '#') continue;

        if (to_upper(first) == "DEFAULT") {
            std::string act;
            if (iss >> act) default_action = to_upper(act);
            continue;
        }

        // Format: ACTION DIRECTION PROTOCOL IP PORT [DOMAIN] [NOTE...]
        Rule r;
        r.action = to_upper(first);
        std::string port_str;
        if (!(iss >> r.direction >> r.protocol >> r.ip >> port_str)) {
            continue; // skip incomplete line
        }
        r.direction = to_upper(r.direction);
        r.protocol = to_upper(r.protocol);

        if (to_upper(port_str) == "ANY" || port_str == "0") {
            r.port = 0;
        } else {
            r.port = std::stoi(port_str);
        }

        if (!(iss >> r.domain)) {
            r.domain = "-";
        }
        std::getline(iss, r.note);
        while (!r.note.empty() && (r.note[0] == ' ' || r.note[0] == '\t')) {
            r.note.erase(0, 1);
        }

        rules.push_back(r);
    }
    return true;
}

bool save_rules(const std::string& filename, const std::vector<Rule>& rules, const std::string& default_action) {
    std::ofstream file(filename);
    if (!file.is_open()) return false;

    file << "# Personal Firewall Rules\n";
    file << "# Format: ACTION DIRECTION PROTOCOL IP PORT DOMAIN NOTE\n";
    file << "# Use ANY for wildcard IP/port/protocol, and - when not matching a domain\n\n";
    file << "DEFAULT " << default_action << "\n\n";

    for (const Rule& r : rules) {
        file << r.action << " "
             << r.direction << " "
             << r.protocol << " "
             << r.ip << " "
             << (r.port == 0 ? "ANY" : std::to_string(r.port)) << " "
             << (r.domain.empty() ? "-" : r.domain);
        if (!r.note.empty()) file << " " << r.note;
        file << "\n";
    }
    return true;
}

void print_rules(const std::vector<Rule>& rules, const std::string& default_action) {
    std::cout << "\nDefault action: " << default_action << "\n";
    std::cout << std::left
              << std::setw(4) << "#"
              << std::setw(7) << "ACT"
              << std::setw(5) << "DIR"
              << std::setw(6) << "PROTO"
              << std::setw(17) << "IP"
              << std::setw(6) << "PORT"
              << std::setw(24) << "DOMAIN"
              << std::setw(6) << "HITS"
              << "NOTE\n";
    std::cout << std::string(85, '-') << "\n";

    for (size_t i = 0; i < rules.size(); i++) {
        const Rule& r = rules[i];
        std::cout << std::left
                  << std::setw(4) << (i + 1)
                  << std::setw(7) << r.action
                  << std::setw(5) << r.direction
                  << std::setw(6) << r.protocol
                  << std::setw(17) << r.ip
                  << std::setw(6) << (r.port == 0 ? "ANY" : std::to_string(r.port))
                  << std::setw(24) << r.domain
                  << std::setw(6) << r.hits
                  << r.note << "\n";
    }
}

int match_rule(const Packet& p, std::vector<Rule>& rules) {
    // Check rules top to bottom — first match wins
    for (size_t i = 0; i < rules.size(); i++) {
        Rule& r = rules[i];

        if (r.direction != "ANY" && r.direction != p.direction) continue;
        if (r.protocol != "ANY" && r.protocol != p.protocol) continue;

        // For IN traffic check the sender IP; for OUT traffic check the destination IP
        std::string target_ip = (p.direction == "IN") ? p.src_ip : p.dst_ip;
        if (!ip_matches(r.ip, target_ip)) continue;

        if (r.port != 0 && p.dst_port != r.port) continue;
        if (!domain_matches(r.domain, p.domain)) continue;

        r.hits++;
        return static_cast<int>(i);
    }
    return -1;
}
