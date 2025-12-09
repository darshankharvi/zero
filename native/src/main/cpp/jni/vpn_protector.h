#pragma once

#include <jni.h>

namespace zero {
namespace jni {

JavaVM* get_jvm();
bool protect_socket(int fd);
int resolve_uid(int protocol, const char* src_ip, int src_port, const char* dst_ip, int dst_port);
void update_telemetry(uint64_t rx, uint64_t tx);
    void update_telemetry(uint64_t rx, uint64_t tx);
    void log_connection(long timestamp, int uid, const char* ip, const char* protocol, int port, long sent, long received, bool blocked, const char* sni = nullptr, float risk_score = 0.0f, int threat_level = 0);
    void report_threat(int uid, const char* type, const char* details, int severity);
}
}