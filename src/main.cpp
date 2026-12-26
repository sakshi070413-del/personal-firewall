#include "firewall.h"

#include <arpa/inet.h>
#include <csignal>
#include <fstream>
#include <iostream>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <string>
#include <sys/socket.h>
#include <unistd.h>

static volatile sig_atomic_t stop_capture = 0;

void handle_ctrl_c(int) {
    stop_capture = 1;
}

void run_live_monitor(Firewall& fw) {
    int sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (sock < 0) {
        std::cout << "Could not open raw socket. Try running with sudo:\n"
                  << "  sudo ./firewall live\n";
        return;
    }

    signal(SIGINT, handle_ctrl_c);
    std::cout << "Monitoring live traffic (passive mode). Press Ctrl+C to stop.\n";

    std::vector<uint8_t> buf(65536);
    while (!stop_capture) {
        sockaddr_ll addr{};
        socklen_t addr_len = sizeof(addr);
        ssize_t bytes = recvfrom(sock, buf.data(), buf.size(), 0,
                                 reinterpret_cast<sockaddr*>(&addr), &addr_len);
        if (bytes <= 0) continue;

        std::vector<uint8_t> raw(buf.begin(), buf.begin() + bytes);
        std::string dir = (addr.sll_pkttype == PACKET_OUTGOING) ? "OUT" : "IN";
        Packet p = parse_packet(raw, dir);
        fw.check_packet(p, true);
    }

    close(sock);
    fw.print_stats();
}

void run_demo(Firewall& fw) {
    fw.reset_stats();
    auto pkts = get_demo_packets();
    std::cout << "Running demo with " << pkts.size() << " sample packets...\n\n";
    for (const auto& item : pkts) {
        Packet p = parse_packet(item.second, item.first);
        fw.check_packet(p, true);
    }
    fw.print_stats();
    fw.print_connections();
}

void show_log_file(const std::string& log_path) {
    std::ifstream in(log_path);
    if (!in.is_open()) {
        std::cout << "No log file found yet (" << log_path << ").\n";
        return;
    }
    std::string line;
    int count = 0;
    while (std::getline(in, line)) {
        std::cout << line << "\n";
        count++;
    }
    if (count == 0) std::cout << "(log is empty)\n";
}

void run_menu(Firewall& fw, const std::string& rules_file) {
    while (true) {
        std::cout << "\n=== Personal Firewall Menu ===\n"
                  << "1. Run demo traffic\n"
                  << "2. View rules\n"
                  << "3. Add a rule\n"
                  << "4. Remove a rule\n"
                  << "5. Save rules to " << rules_file << "\n"
                  << "6. View firewall.log\n"
                  << "7. Exit\n"
                  << "Choice: ";

        int choice = 0;
        if (!(std::cin >> choice)) break;

        if (choice == 1) {
            run_demo(fw);
        } else if (choice == 2) {
            print_rules(fw.rules, fw.default_action);
        } else if (choice == 3) {
            Rule r;
            std::cout << "Action (ALLOW/DROP): ";
            std::cin >> r.action;
            std::cout << "Direction (IN/OUT/ANY): ";
            std::cin >> r.direction;
            std::cout << "Protocol (TCP/UDP/ICMP/ANY): ";
            std::cin >> r.protocol;
            std::cout << "IP (exact, prefix like 10.0.0.*, or ANY): ";
            std::cin >> r.ip;
            std::cout << "Destination port (0 for ANY): ";
            std::cin >> r.port;
            std::cout << "Domain to match (- for none): ";
            std::cin >> r.domain;
            std::cout << "Short note: ";
            std::cin.ignore();
            std::getline(std::cin, r.note);

            fw.rules.push_back(r);
            std::cout << "Rule added! (Choose option 5 to save it.)\n";
        } else if (choice == 4) {
            print_rules(fw.rules, fw.default_action);
            std::cout << "Rule number to remove: ";
            int num = 0;
            std::cin >> num;
            if (num >= 1 && num <= static_cast<int>(fw.rules.size())) {
                fw.rules.erase(fw.rules.begin() + (num - 1));
                std::cout << "Rule removed.\n";
            } else {
                std::cout << "Invalid rule number.\n";
            }
        } else if (choice == 5) {
            if (save_rules(rules_file, fw.rules, fw.default_action)) {
                std::cout << "Saved rules to " << rules_file << "\n";
            } else {
                std::cout << "Failed to save rules.\n";
            }
        } else if (choice == 6) {
            show_log_file("firewall.log");
        } else if (choice == 7) {
            break;
        } else {
            std::cout << "Please enter a number from 1 to 7.\n";
        }
    }
}

void print_help(const char* prog) {
    std::cout << "Simple C++ Personal Firewall\n\n"
              << "Usage:\n"
              << "  " << prog << " demo               Run built-in sample traffic\n"
              << "  " << prog << " menu               Open simple interactive menu\n"
              << "  " << prog << " pcap <file>        Analyze packets from a .pcap file\n"
              << "  " << prog << " makepcap <file>    Save the demo traffic to a .pcap file\n"
              << "  sudo " << prog << " live          Monitor live network traffic (Linux)\n";
}

int main(int argc, char* argv[]) {
    std::string rules_file = "rules.txt";
    std::string mode = (argc >= 2) ? argv[1] : "menu";

    if (mode == "help" || mode == "--help" || mode == "-h") {
        print_help(argv[0]);
        return 0;
    }

    if (mode == "makepcap") {
        if (argc < 3) {
            std::cout << "Usage: " << argv[0] << " makepcap <output.pcap>\n";
            return 1;
        }
        if (write_demo_pcap(argv[2])) {
            std::cout << "Saved demo packets to " << argv[2] << "\n";
            return 0;
        }
        std::cout << "Could not write " << argv[2] << "\n";
        return 1;
    }

    Firewall fw("firewall.log");
    if (!fw.load_policy(rules_file)) {
        std::cout << "Warning: could not open " << rules_file
                  << ", starting with default action DROP.\n";
    } else {
        std::cout << "Loaded " << fw.rules.size() << " rules from " << rules_file << "\n";
    }

    if (mode == "demo") {
        run_demo(fw);
    } else if (mode == "menu") {
        run_menu(fw, rules_file);
    } else if (mode == "pcap") {
        if (argc < 3) {
            std::cout << "Usage: " << argv[0] << " pcap <file.pcap>\n";
            return 1;
        }
        if (read_and_run_pcap(argv[2], fw)) {
            fw.print_stats();
        }
    } else if (mode == "live") {
        run_live_monitor(fw);
    } else {
        print_help(argv[0]);
        return 1;
    }

    return 0;
}
