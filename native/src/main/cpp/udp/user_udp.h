#pragma once

#include <functional>
#include <cstdint>
#include <vector>
#include <mutex>
#include <unordered_map>
#include <atomic>
#include "../core/connection_worker_pool.h" // Include NativeVpnConnection definition

namespace zero {
namespace udp {

// Callback for sending raw IP packets back to the TUN interface
using TunWriteCallback = std::function<void(const uint8_t*, size_t)>;

class UdpConnection : public zero::core::NativeVpnConnection {
public:
    virtual ~UdpConnection() = default;
    virtual void on_tun_packet(const uint8_t* payload, size_t len) = 0;
    virtual void close_connection() = 0;
    virtual uint64_t last_activity() const = 0;
    virtual bool is_dns() const = 0;
    virtual bool is_closed() const = 0;
    virtual void start_setup() = 0; // Add start_setup
    
    void set_tun_write_callback(TunWriteCallback cb) { tun_write_cb_ = cb; }

protected:
    TunWriteCallback tun_write_cb_;
};

class UdpProxyConnection : public UdpConnection {
public:
    UdpProxyConnection(uint32_t src_ip, uint16_t src_port, uint32_t dst_ip, uint16_t dst_port);
    ~UdpProxyConnection();

    void start_setup() override; // Implement start_setup

    // NativeVpnConnection implementations
    void complete_setup(zero::core::ConnectionSetupResult result, int upstream_fd, int resolved_uid) override;
    int get_protocol() const override;
    uint32_t get_src_ip_v4() const override;
    uint32_t get_dst_ip_v4() const override;
    void get_src_ip_v6(in6_addr& out) const override { (void)out; }
    void get_dst_ip_v6(in6_addr& out) const override { (void)out; }
    uint16_t get_src_port() const override;
    uint16_t get_dst_port() const override;

    void on_tun_packet(const uint8_t* payload, size_t len) override;
    void close_connection() override;

    uint64_t last_activity() const override { return last_activity_; }
    bool is_dns() const override { return dst_port_ == htons(53); }
    bool is_closed() const override { return state_ == State::CLOSED; }

private:
    void read_upstream();
    void send_back_to_tun(const uint8_t* data, size_t len);

    int upstream_fd_ = -1;
    uint32_t src_ip_, dst_ip_;
    uint16_t src_port_, dst_port_;
    
    enum class State { CLOSED, PENDING_SETUP, ESTABLISHED };
    State state_;

    uint64_t last_activity_;
    int uid_ = 0;
    std::atomic<bool> analysis_started_ = {false};
    uint64_t bytes_sent_;
    uint64_t bytes_received_;

    std::vector<std::vector<uint8_t>> pending_packets_;
};

class UdpConnectionManager {
public:
    static UdpConnectionManager* instance();
    
    void set_tun_write_callback(TunWriteCallback cb);

    UdpConnection* get_or_create_connection(uint32_t src_ip, uint16_t src_port, uint32_t dst_ip, uint16_t dst_port);
    void remove_connection(uint32_t src_ip, uint16_t src_port, uint32_t dst_ip, uint16_t dst_port);
    
    void cleanup_stale_connections(uint64_t timeout_ms);
    void reset_all_connections();

private:
    UdpConnectionManager() = default;
    
    struct UdpKey {
        uint32_t s_ip, d_ip;
        uint16_t s_port, d_port;
        
        bool operator==(const UdpKey& o) const {
            return s_ip == o.s_ip && d_ip == o.d_ip && s_port == o.s_port && d_port == o.d_port;
        }
    };
    
    struct UdpKeyHash {
        std::size_t operator()(const UdpKey& k) const {
            return std::hash<uint32_t>{}(k.s_ip) ^ (std::hash<uint32_t>{}(k.d_ip) << 1) ^
                   (std::hash<uint16_t>{}(k.s_port) << 2) ^ (std::hash<uint16_t>{}(k.d_port) << 3);
        }
    };

    UdpKey make_key(uint32_t src_ip, uint16_t src_port, uint32_t dst_ip, uint16_t dst_port);

    std::unordered_map<UdpKey, std::shared_ptr<UdpConnection>, UdpKeyHash> connections_;
    std::mutex mutex_;
    TunWriteCallback tun_write_cb_;
};

}
}
