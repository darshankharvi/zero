#pragma once

#include <functional>
#include <cstdint>
#include <vector>
#include <mutex>
#include <map>
#include <array> // Added
#include "../core/connection_worker_pool.h" // Include NativeVpnConnection definition

namespace zero {
namespace tcp {

using TunWriteCallback = std::function<void(const uint8_t*, size_t)>;

struct PseudoHeader {
    uint32_t source_address;
    uint32_t dest_address;
    uint8_t placeholder;
    uint8_t protocol;
    uint16_t tcp_length;
};

class TcpConnection : public zero::core::NativeVpnConnection {
public:
    virtual ~TcpConnection() = default;
    virtual bool on_tun_packet(const uint8_t* ip_header, int ip_len, const uint8_t* tcp_header, int tcp_len, const uint8_t* payload, size_t payload_len) = 0;
    virtual void on_upstream_data(const std::vector<uint8_t>& data) = 0;
    virtual void close_connection() = 0;
    void set_tun_write_callback(TunWriteCallback cb) { tun_write_cb_ = cb; }
    
    // Helper to check if connection is effectively closed/dead
    virtual bool is_closed() const = 0;
    virtual uint64_t last_activity() const = 0;
    
    // Called periodically to handle retransmission and timeouts
    virtual void check_timeouts() = 0;
    
    // Forcefully reset connection (send RST)
    virtual void reset_connection() = 0;

protected:
    TunWriteCallback tun_write_cb_;
    uint32_t src_ip_;
    uint16_t src_port_;
    uint32_t dst_ip_;
    uint16_t dst_port_;
};

class TcpConnectionManager {
public:
    static TcpConnectionManager* instance();
    void set_tun_write_callback(TunWriteCallback cb);
    
    TcpConnection* create_connection(uint32_t src_ip, uint16_t src_port, uint32_t dst_ip, uint16_t dst_port);
    TcpConnection* get_connection(uint32_t src_ip, uint16_t src_port, uint32_t dst_ip, uint16_t dst_port);
    void remove_connection(uint32_t src_ip, uint16_t src_port, uint32_t dst_ip, uint16_t dst_port);
    
    void evict_oldest_connection();
    
    void cleanup_closed_connections();
    void reset_all_connections();

private:
    TcpConnectionManager() = default;
    
    struct TcpKey {
        uint32_t src_ip;
        uint32_t dst_ip;
        uint16_t src_port;
        uint16_t dst_port;
        
        bool operator==(const TcpKey& other) const {
            return src_ip == other.src_ip && dst_ip == other.dst_ip &&
                   src_port == other.src_port && dst_port == other.dst_port;
        }
    };
    
    struct TcpKeyHash {
        std::size_t operator()(const TcpKey& k) const {
            return std::hash<uint32_t>{}(k.src_ip) ^ (std::hash<uint32_t>{}(k.dst_ip) << 1) ^
                   (std::hash<uint16_t>{}(k.src_port) << 2) ^ (std::hash<uint16_t>{}(k.dst_port) << 3);
        }
    };

    TcpKey make_key(uint32_t src_ip, uint16_t src_port, uint32_t dst_ip, uint16_t dst_port);

    static constexpr size_t NUM_SHARDS = 8;
    struct Shard {
        std::unordered_map<TcpKey, std::shared_ptr<TcpConnection>, TcpKeyHash> connections;
        std::mutex mutex;
    };
    std::array<Shard, NUM_SHARDS> shards_;
    
    size_t get_shard_index(const TcpKey& key) {
        return TcpKeyHash{}(key) % NUM_SHARDS;
    }

    TunWriteCallback tun_write_cb_;
};

}
}
