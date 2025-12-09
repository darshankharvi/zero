#pragma once

#include "user_tcp.h"
#include <netinet/in.h>
#include <deque>
#include <cstdint>
#include "../core/circular_buffer.h"

namespace zero {
namespace tcp {

class TcpProxyConnectionV6 : public TcpConnection {
public:
    TcpProxyConnectionV6(const struct in6_addr& src_ip, uint16_t src_port, const struct in6_addr& dst_ip, uint16_t dst_port);
    ~TcpProxyConnectionV6();

    bool on_tun_packet(const uint8_t* ip_header, int ip_len, const uint8_t* tcp_header, int tcp_len, const uint8_t* payload, size_t payload_len) override;
    void on_upstream_data(const std::vector<uint8_t>& data) override;
    void close_connection() override;
    void reset_connection() override;
    
    // Helper for Async Callback
    void set_fast_path(bool val) { fast_path_ = val; }
    
    bool is_closed() const override { return state_ == State::CLOSED; }
    uint64_t last_activity() const override { return last_activity_; }
    
    void check_timeouts() override;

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
    void connect_upstream();
    void write_upstream(const uint8_t* data, size_t len);
    void flush_upstream_buffer();
    void read_upstream();
    void send_syn_ack();
    void send_ack();
    void send_data_to_tun(const uint8_t* data, size_t len);
    void send_tcp_packet(uint8_t flags, const uint8_t* payload, size_t payload_len);
    void send_raw_tcp_packet(uint8_t flags, uint32_t seq, uint32_t ack, const uint8_t* payload, size_t payload_len);

    struct in6_addr src_ip_;
    struct in6_addr dst_ip_;
    uint16_t src_port_;
    uint16_t dst_port_;
    uint32_t my_seq_;
    uint32_t client_seq_;
    
    enum class State { CLOSED, PENDING_SETUP, SYN_RECEIVED, ESTABLISHED, FIN_WAIT, CLOSE_WAIT };
    State state_;
    
    int upstream_fd_ = -1;
    zero::core::CircularBuffer pending_upstream_buffer_;
    uint64_t last_activity_;
    
    struct SentSegment {
        uint32_t seq;
        uint32_t len;
        uint64_t tx_time;
        uint8_t flags;
        std::vector<uint8_t> data;
        int retries;
    };
    std::deque<SentSegment> unacked_queue_;
    std::map<uint32_t, std::vector<uint8_t>> out_of_order_buffer_;
    void process_payload(const uint8_t* payload, size_t payload_len);

    uint64_t rto_ms_;
    uint64_t srtt_ = 0;
    uint64_t rttvar_ = 0;
    void update_rtt(uint64_t measured_rtt);
    
    int uid_ = -1;
    uint64_t bytes_sent_ = 0;
    uint64_t bytes_received_ = 0;
    
    uint8_t snd_wscale_ = 0;
    uint8_t rcv_wscale_ = 0;
    
    uint32_t peer_window_;
    bool analysis_complete_;
    
    // Analysis
    std::atomic<bool> fast_path_ = {false};
    std::atomic<bool> analysis_started_ = {false};
    std::string sni_;
    float risk_score_ = 0.0f;
    int threat_level_ = 0;
    
    uint16_t peer_mss_ = 1350;
    uint32_t last_ack_num_ = 0;
    int dup_acks_ = 0;
};

class TcpConnectionManagerV6 {
public:
    static TcpConnectionManagerV6* instance();
    void set_tun_write_callback(TunWriteCallback cb);
    
    TcpConnection* create_connection(const struct in6_addr& src_ip, uint16_t src_port, const struct in6_addr& dst_ip, uint16_t dst_port);
    TcpConnection* get_connection(const struct in6_addr& src_ip, uint16_t src_port, const struct in6_addr& dst_ip, uint16_t dst_port);
    void remove_connection(const struct in6_addr& src_ip, uint16_t src_port, const struct in6_addr& dst_ip, uint16_t dst_port);
    
    void cleanup_closed_connections();
    void reset_all_connections();

private:
    TcpConnectionManagerV6() = default;
    
    struct KeyV6 {
        struct in6_addr src;
        uint16_t src_port;
        struct in6_addr dst;
        uint16_t dst_port;
        
        bool operator<(const KeyV6& other) const;
    };

    std::map<KeyV6, std::shared_ptr<TcpConnection>> connections_;
    std::mutex mutex_;
    TunWriteCallback tun_write_cb_;
};

}
}