#pragma once

#pragma once

#include "../udp/user_udp.h"
#include <netinet/in.h>
#include <cstdint>
#include <unordered_map>
#include <atomic>
#include "../core/connection_worker_pool.h" // Include NativeVpnConnection definition

namespace zero {
namespace udp {

class UdpProxyConnectionV6 : public UdpConnection {
public:
    UdpProxyConnectionV6(const struct in6_addr& src_ip, uint16_t src_port, const struct in6_addr& dst_ip, uint16_t dst_port);
    ~UdpProxyConnectionV6();

    void start_setup() override;

    void on_tun_packet(const uint8_t* payload, size_t len) override;
    void close_connection() override;
    uint64_t last_activity() const override { return last_activity_; } 
    bool is_closed() const override { return state_ == State::CLOSED; } 
    bool is_dns() const override { return dst_port_ == htons(53); }

    // NativeVpnConnection implementations
    void complete_setup(zero::core::ConnectionSetupResult result, int upstream_fd, int resolved_uid) override;
    int get_protocol() const override;
    uint32_t get_src_ip_v4() const override;
    uint32_t get_dst_ip_v4() const override;
    void get_src_ip_v6(in6_addr& out) const override;
    void get_dst_ip_v6(in6_addr& out) const override;
    uint16_t get_src_port() const override;
    uint16_t get_dst_port() const override;

private:
    void read_upstream();
    void send_back_to_tun(const uint8_t* data, size_t len);

    struct in6_addr src_ip_;
    struct in6_addr dst_ip_;
    uint16_t src_port_;
    uint16_t dst_port_;
    int upstream_fd_ = -1;
    
    enum class State { CLOSED, PENDING_SETUP, ESTABLISHED };
    State state_;

    uint64_t last_activity_;
    int uid_ = -1;
    uint64_t bytes_sent_ = 0;
    uint64_t bytes_received_ = 0;
    std::atomic<bool> analysis_started_ = {false};
};

class UdpConnectionManagerV6 {
public:
    static UdpConnectionManagerV6* instance();
    void set_tun_write_callback(TunWriteCallback cb);
    
    UdpConnection* get_or_create_connection(const struct in6_addr& src_ip, uint16_t src_port, const struct in6_addr& dst_ip, uint16_t dst_port);
    void remove_connection(const struct in6_addr& src_ip, uint16_t src_port, const struct in6_addr& dst_ip, uint16_t dst_port);
    void cleanup_stale_connections(uint64_t timeout_ms);
    void reset_all_connections();

private:
    UdpConnectionManagerV6() = default;
    
    struct KeyV6 {
        struct in6_addr src;
        uint16_t src_port;
        struct in6_addr dst;
        uint16_t dst_port;
        
        bool operator==(const KeyV6& other) const {
            return src_port == other.src_port && dst_port == other.dst_port &&
                   memcmp(&src, &other.src, sizeof(src)) == 0 &&
                   memcmp(&dst, &other.dst, sizeof(dst)) == 0;
        }
    };
    
    struct KeyV6Hash {
        std::size_t operator()(const KeyV6& k) const {
            // Simple hash: mix first 4 bytes of IPs + ports
            uint32_t s = *(uint32_t*)k.src.s6_addr;
            uint32_t d = *(uint32_t*)k.dst.s6_addr;
            return std::hash<uint32_t>{}(s) ^ (std::hash<uint32_t>{}(d) << 1) ^
                   (std::hash<uint16_t>{}(k.src_port) << 2) ^ (std::hash<uint16_t>{}(k.dst_port) << 3);
        }
    };

    std::unordered_map<KeyV6, std::shared_ptr<UdpConnection>, KeyV6Hash> connections_;
    std::mutex mutex_;
    TunWriteCallback tun_write_cb_;
};

}
}
