#ifndef RULES_H
#define RULES_H

#include "packet_parser.h"

#include <string>
#include <vector>

// One firewall rule loaded from rules.txt
struct Rule {
    std::string action;     // "ALLOW" or "DROP"
    std::string direction;  // "IN", "OUT", or "ANY"
    std::string protocol;   // "TCP", "UDP", "ICMP", or "ANY"
    std::string ip;         // exact IP, prefix like "203.0.113.*", or "ANY"
    int port;               // destination port, or 0 for ANY
    std::string domain;     // optional domain to match, or "-" for none
    std::string note;       // short description
    int hits;               // how many packets matched this rule

    Rule() : port(0), hits(0) {}
};

// Load rules from a plain text file. Returns false if file can't be opened.
bool load_rules(const std::string& filename, std::vector<Rule>& rules, std::string& default_action);

// Save rules back to the text file
bool save_rules(const std::string& filename, const std::vector<Rule>& rules, const std::string& default_action);

// Print all rules in a simple table
void print_rules(const std::vector<Rule>& rules, const std::string& default_action);

// Check one packet against all rules (first match wins).
// Returns index of matched rule, or -1 if no rule matched.
int match_rule(const Packet& p, std::vector<Rule>& rules);

#endif
