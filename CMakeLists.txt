cmake_minimum_required(VERSION 3.10)
project(personal_firewall LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(firewall
    src/main.cpp
    src/packet_parser.cpp
    src/rules.cpp
    src/firewall.cpp
)

add_executable(test_firewall
    test_firewall.cpp
    src/packet_parser.cpp
    src/rules.cpp
    src/firewall.cpp
)
