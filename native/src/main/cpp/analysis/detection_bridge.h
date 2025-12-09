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
    
    struct FlowMetrics {
        uint32_t flow_id;
        float packet_rate_pps;
        uint32_t bytes_up;
        uint32_t bytes_down;
        uint64_t timestamp;
    };

    struct AnalysisResult {
        float score;
        int32_t threat_level;
        bool is_new_domain;
    };
    
    void analyze_flow_risk(const FlowMetrics* metrics, const char* sni, const char* host, uint16_t tls_version, const char* app_pkg, AnalysisResult* out_result);
}

class DetectionBridge {
public:
    static std::string extract_sni(const std::vector<uint8_t>& payload, int* out_flags = nullptr);
    static std::string extract_quic_sni(const std::vector<uint8_t>& payload);
    static int get_ja3_score(const std::vector<uint8_t>& payload);
    static bool is_quic(const std::vector<uint8_t>& payload);
    static bool is_dns(const std::vector<uint8_t>& payload);
    
    static AnalysisResult analyze_risk(uint32_t flow_id, float pps, uint32_t tx, uint32_t rx, uint64_t ts, const std::string& sni, const std::string& host, uint16_t tls_ver, const std::string& pkg);
};

}
}