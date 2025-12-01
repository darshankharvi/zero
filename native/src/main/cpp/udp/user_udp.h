#pragma once

#include <functional>
#include <cstdint>
#include <vector>
#include <mutex>
#include <unordered_map>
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
    void set_tun_write_callback(TunWriteCallback cb) { tun_write_cb_ = cb; }
    
    virtual uint64_t last_activity() const = 0;
    virtual bool is_dns() const = 0;
    virtual bool is_closed() const = 0;

protected:
    TunWriteCallback tun_write_cb_;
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

    std::unordered_map<UdpKey, UdpConnection*, UdpKeyHash> connections_;
    std::mutex mutex_;
    TunWriteCallback tun_write_cb_;
};

}
}
