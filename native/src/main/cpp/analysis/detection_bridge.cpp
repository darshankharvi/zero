#include "detection_bridge.h"
#include <vector>
#include <string>
#include <cstring>

namespace zero {
namespace analysis {

std::string DetectionBridge::extract_sni(const std::vector<uint8_t>& payload, int* out_flags) {
    if (payload.empty()) return "";
    char buffer[256] = {0};
    int len = analyze_tcp_payload(payload.data(), payload.size(), (uint8_t*)buffer, sizeof(buffer), out_flags);
    if (len > 0) {
        return std::string(buffer, len);
    }
    return "";
}

std::string DetectionBridge::extract_quic_sni(const std::vector<uint8_t>& payload) {
    if (payload.empty()) return "";
    char buffer[256] = {0};
    int len = analyze_quic_sni(payload.data(), payload.size(), (uint8_t*)buffer, sizeof(buffer));
    if (len > 0) {
        return std::string(buffer, len);
    }
    return "";
}

int DetectionBridge::get_ja3_score(const std::vector<uint8_t>& payload) {
    if (payload.empty()) return 0;
    return analyze_tcp_fingerprint(payload.data(), payload.size());
}

bool DetectionBridge::is_quic(const std::vector<uint8_t>& payload) {
    if (payload.empty()) return false;
    int res = analyze_udp_payload(payload.data(), payload.size());
    return res == 1 || res == 2;
}

bool DetectionBridge::is_dns(const std::vector<uint8_t>& payload) {
    if (payload.empty()) return false;
    int res = analyze_udp_payload(payload.data(), payload.size());
    return res == 100;
}

AnalysisResult DetectionBridge::analyze_risk(uint32_t flow_id, float pps, uint32_t tx, uint32_t rx, uint64_t ts, const std::string& sni, const std::string& host, uint16_t tls_ver, const std::string& pkg) {
    FlowMetrics metrics = { flow_id, pps, tx, rx, ts };
    AnalysisResult res = { 0.0f, 0, false };
    
    analyze_flow_risk(
        &metrics, 
        sni.empty() ? nullptr : sni.c_str(), 
        host.empty() ? nullptr : host.c_str(), 
        tls_ver, 
        pkg.empty() ? nullptr : pkg.c_str(), 
        &res
    );
    
    return res;
}

}
}