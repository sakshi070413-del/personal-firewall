# Personal Firewall (C++)

A simple personal firewall project written in C++ to practice **network security**, **packet filtering**, and **protocol analysis**.

![Personal Firewall demo output](screenshot.png)

## What it does
- Reads raw Ethernet + IPv4 packet bytes and parses **TCP**, **UDP**, and **ICMP** headers
- Checks IPv4 header checksums and drops broken/truncated packets
- Detects simple application info: **DNS** domain names and **HTTP** `Host` headers
- Filters incoming (`IN`) and outgoing (`OUT`) traffic using a plain text `rules.txt` file
- Tracks basic allowed connections so reply packets are recognized as `ESTABLISHED`
- Flags weird TCP scan flags (`NULL`, `SYN+FIN`, `SYN+RST`, `XMAS`)
- Limits inbound SSH (`port 22`) attempts to 3 per IP
- Prints a `[ALERT]` warning if one IP hits 5 or more different inbound ports (basic port scan detection)
- Saves all decisions to `firewall.log`
- Works with sample demo packets, `.pcap` files, and Linux live passive capture (`AF_PACKET`)

## Files
```text
personal-firewall/
├── src/
│   ├── main.cpp           # Command line modes, interactive menu, and live monitor
│   ├── packet_parser.h    # Packet struct and helper declarations
│   ├── packet_parser.cpp  # Parses Ethernet, IPv4, TCP, UDP, ICMP, DNS, HTTP
│   ├── rules.h            # Rule struct and declarations
│   ├── rules.cpp          # Loads/saves rules.txt and matches packets
│   ├── firewall.h         # Firewall class and PCAP helper declarations
│   └── firewall.cpp       # Filtering logic, connection tracking, alerts, PCAP I/O
├── rules.txt              # Editable firewall rules
├── test_firewall.cpp      # Basic tests
├── CMakeLists.txt         # Optional CMake build file
└── README.md
```

## How to build and run

### Option 1: Using g++ (simplest)
```bash
g++ -std=c++17 -Wall -o firewall src/main.cpp src/packet_parser.cpp src/rules.cpp src/firewall.cpp
```

### Option 2: Using CMake
```bash
cmake -B build
cmake --build build
./build/firewall demo
```

### Run modes
```bash
# Run sample normal + suspicious packets
./firewall demo

# Open the interactive menu (view/add/remove/save rules, view log)
./firewall menu

# Save the sample traffic to a .pcap file and read it back
./firewall makepcap sample.pcap
./firewall pcap sample.pcap

# Monitor live traffic on Linux (passive only, needs root)
sudo ./firewall live
```

### Run tests
```bash
g++ -std=c++17 -Wall -o test_firewall test_firewall.cpp src/packet_parser.cpp src/rules.cpp src/firewall.cpp
./test_firewall
```

## Rule format (`rules.txt`)
```text
# ACTION DIRECTION PROTOCOL IP PORT DOMAIN NOTE
DEFAULT DROP

ALLOW OUT TCP  ANY          443  -                allow HTTPS
DROP  IN  ANY  203.0.113.*  ANY  -                block suspicious subnet
DROP  OUT ANY  ANY          ANY  tracker.badsite  block tracker domain
DROP  IN  TCP  ANY          23   -                block telnet
```

Rules are checked from top to bottom and the **first match wins**. If nothing matches, the `DEFAULT` action is used (`DROP`).

## Sample output (`./firewall demo`)
```text
Loaded 12 rules from rules.txt
Running demo with 23 sample packets...

[ALLOW] OUT NEW UDP 192.168.1.10:54000 -> 1.1.1.1:53 DNS(example.com) -- rule #8 (allow DNS)
[ALLOW] IN ESTABLISHED UDP 1.1.1.1:53 -> 192.168.1.10:54000 DNS(example.com) -- reply to allowed connection
[DROP] OUT NEW UDP 192.168.1.10:54001 -> 1.1.1.1:53 DNS(ads.tracker.badsite) -- rule #4 (block tracker domain)
[DROP] IN INVALID TCP 198.51.100.9:40000 -> 192.168.1.10:22 [FIN,PSH,URG] -- suspicious TCP flags (FIN,PSH,URG)
[DROP] IN NEW TCP 192.0.2.77:42003 -> 192.168.1.10:22 [SYN] -- SSH rate limit exceeded (>3 attempts)
[ALERT] Possible port scan from 198.51.100.20 (5 different ports)
```

## Notes
- This is a learning project, so live mode (`sudo ./firewall live`) only **monitors and logs** packets passively—it does not modify system `iptables` rules or actually block OS traffic on its own.
- Tested on Linux with `g++ 13` (Ubuntu 24.04).
- Ideas to add later: IPv6 support, reading TLS SNI hostnames, and connecting to `libnetfilter_queue` (`NFQUEUE`) on Linux to really drop live packets.
