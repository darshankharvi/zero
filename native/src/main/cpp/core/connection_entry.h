#pragma once

#include <cstdint>
#include <netinet/in.h>
#include <functional>

namespace zero {
namespace core {

struct ConnectionKey {
    uint32_t src_ip;   // Network byte order
    uint16_t src_port; // Network byte order
    uint32_t dst_ip;   // Network byte order
    uint16_t dst_port; // Network byte order
    uint8_t protocol;

    bool operator==(const ConnectionKey& other) const {
        return src_ip == other.src_ip &&
               src_port == other.src_port &&
               dst_ip == other.dst_ip &&
               dst_port == other.dst_port &&
               protocol == other.protocol;
    }
};

struct ConnectionKeyHash {
    std::size_t operator()(const ConnectionKey& k) const {
        // Simple hash combination
        return std::hash<uint32_t>()(k.src_ip) ^
               (std::hash<uint32_t>()(k.dst_ip) << 1) ^
               (std::hash<uint16_t>()(k.src_port) << 2) ^
               (std::hash<uint16_t>()(k.dst_port) << 3) ^
               std::hash<uint8_t>()(k.protocol);
    }
};

struct ConnectionEntry {
    int upstream_fd = -1;
    uint64_t last_activity_ms = 0;
    
    // State flags
    bool is_established = false;
    
    // NAT mapping info (reverse key info)
    uint32_t mapped_ip = 0;
    uint16_t mapped_port = 0;

    // TCP State (simplified for now)
    uint32_t src_seq = 0;
    uint32_t dst_seq = 0;
    
    // Passthrough mode flag
    bool is_passthrough = false;
};

}
}
