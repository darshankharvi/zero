#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace zero {
namespace analysis {

extern "C" {
    int analyze_tcp_payload(const uint8_t* data, size_t len, uint8_t* out_sni, size_t out_sni_cap, int* out_flags);
    int analyze_tcp_fingerprint(const uint8_t* data, size_t len);
    int analyze_udp_payload(const uint8_t* data, size_t len);
    int analyze_quic_sni(const uint8_t* data, size_t len, uint8_t* out_sni, size_t out_sni_cap);
}

class DetectionBridge {
public:
    static std::string extract_sni(const std::vector<uint8_t>& payload, int* out_flags = nullptr);
    static std::string extract_quic_sni(const std::vector<uint8_t>& payload);
    static int get_ja3_score(const std::vector<uint8_t>& payload);
    static bool is_quic(const std::vector<uint8_t>& payload);
    static bool is_dns(const std::vector<uint8_t>& payload);
};

}
}