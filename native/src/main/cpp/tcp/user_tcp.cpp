#include "user_tcp.h"
#include "../core/epoll_loop.h"
#include "../core/garbage_collector.h"
#include "../jni/vpn_protector.h"
#include "../core/policy_manager.h"
#include "../analysis/detection_bridge.h"
#include "../core/circular_buffer.h"
#include "../core/segment_pool.h"
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <cstring>
#include <android/log.h>
#include <map>
#include <mutex>
#include <deque>
#include <cerrno>
#include <ctime>
#include <algorithm>
#include <vector>
#include <memory>

#define LOG_TAG "ZeroUserTcp"
#define LOGI(...)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

namespace zero {
namespace tcp {

uint64_t get_now_ms() {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

uint16_t checksum(const void* data, int len);

// Ensure we refer to the base class correctly
using BaseTcpConnection = ::zero::tcp::TcpConnection;

class TcpProxyConnection : public BaseTcpConnection {
private:
    enum class State { CLOSED, PENDING_SETUP, SYN_RECEIVED, ESTABLISHED, FIN_WAIT, CLOSE_WAIT };

    struct SentSegment {
        uint32_t seq;
        uint32_t len;
        uint64_t tx_time;
        uint8_t flags;
        ::zero::core::ScopedSegment data;
        int retries;
    };
    
    ::zero::core::CircularBuffer pending_upstream_buffer_;
    State state_;
    int upstream_fd_ = -1;
    
    uint32_t my_seq_;
    uint32_t client_seq_;
    uint64_t last_activity_;
    
    // Congestion Control
    uint64_t srtt_;
    uint64_t rttvar_;
    uint64_t rto_ms_;
    uint32_t cwnd_;
    uint32_t ssthresh_;
    uint32_t bytes_in_flight_;
    
    // Flow Control
    uint32_t peer_window_;
    uint16_t peer_mss_;
    uint8_t snd_wscale_;
    uint8_t rcv_wscale_;
    
    // Fast Retransmit
    uint32_t last_ack_num_;
    int dup_acks_;
    
    // Data
    std::deque<SentSegment> unacked_queue_;
    std::map<uint32_t, ::zero::core::ScopedSegment> out_of_order_buffer_;
    
    // Analysis
    std::atomic<bool> fast_path_;
    std::atomic<bool> analysis_started_;
    uint64_t bytes_sent_;
    uint64_t bytes_received_;
    int uid_ = -1;
    
    // Delayed ACK
    bool ack_pending_ = false;
    uint64_t ack_pending_since_ = 0;
    
    // Results
    std::string sni_;
    float risk_score_ = 0.0f;
    int threat_level_ = 0;

public:
    TcpProxyConnection(uint32_t src_ip, uint16_t src_port, uint32_t dst_ip, uint16_t dst_port)
        : pending_upstream_buffer_(64 * 1024), state_(State::PENDING_SETUP), fast_path_(false), analysis_started_(false) {
        
        this->src_ip_ = src_ip;
        this->src_port_ = src_port;
        this->dst_ip_ = dst_ip;
        this->dst_port_ = dst_port;
        
        my_seq_ = 1000;
        client_seq_ = 0;
        last_activity_ = get_now_ms();
        srtt_ = 0;
        rttvar_ = 0;
        rto_ms_ = 1000;
        peer_window_ = 65535;
        peer_mss_ = 1350;
        
        cwnd_ = peer_mss_ * 10;
        ssthresh_ = 65535U * 65535U;
        bytes_in_flight_ = 0;
        
        bytes_sent_ = 0;
        bytes_received_ = 0;
        rcv_wscale_ = 6; 
        snd_wscale_ = 0; 
        
        last_ack_num_ = 0;
        dup_acks_ = 0;
        
        ::zero::core::EpollLoop::instance()->increment_connections();
    }

    ~TcpProxyConnection() {
        ::zero::core::EpollLoop::instance()->decrement_connections();
        if (upstream_fd_ != -1) close(upstream_fd_);
    }

    void complete_setup(::zero::core::ConnectionSetupResult result, int upstream_fd, int resolved_uid) override {
        if (result == ::zero::core::ConnectionSetupResult::SUCCESS || result == ::zero::core::ConnectionSetupResult::TCP_CONNECT_IN_PROGRESS) {
            this->uid_ = resolved_uid;
            this->upstream_fd_ = upstream_fd;
            this->state_ = State::ESTABLISHED;
            
            ::zero::core::EpollLoop::instance()->addFd(upstream_fd_, EPOLLIN | EPOLLOUT | EPOLLET, [this](uint32_t events) {
                last_activity_ = get_now_ms();
                if (events & EPOLLOUT) flush_upstream_buffer();
                if (events & EPOLLIN) read_upstream();
                if (events & (EPOLLERR | EPOLLHUP)) close_connection();
            });

            flush_upstream_buffer();
        } else {
            if (result == ::zero::core::ConnectionSetupResult::POLICY_BLOCKED) {
                char dst_ip_str[INET_ADDRSTRLEN];
                inet_ntop(AF_INET, &dst_ip_, dst_ip_str, INET_ADDRSTRLEN);
                ::zero::jni::log_connection((long)time(nullptr) * 1000, resolved_uid, dst_ip_str, "TCP", ntohs(dst_port_), 0, 0, true);
            }
            close_connection();
        }
    }

    int get_protocol() const override { return IPPROTO_TCP; }
    uint32_t get_src_ip_v4() const override { return src_ip_; }
    uint32_t get_dst_ip_v4() const override { return dst_ip_; }
    uint16_t get_src_port() const override { return src_port_; }
    uint16_t get_dst_port() const override { return dst_port_; }

    bool is_closed() const override { return state_ == State::CLOSED; }
    uint64_t last_activity() const override { return last_activity_; }

    void reset_connection() override {
        send_rst_to_tun();
        close_connection();
    }

    // Helper for Async Callback
    void set_fast_path(bool val) { fast_path_ = val; }

    void check_timeouts() override {
        uint64_t now = get_now_ms();
        if (ack_pending_ && (now - ack_pending_since_ > 40)) { 
            send_ack();
        }
        if (unacked_queue_.empty()) return;
        
        for (auto& seg : unacked_queue_) {
            if (now - seg.tx_time > rto_ms_) {
                send_raw_tcp_packet(seg.flags, seg.seq, client_seq_, seg.data.data(), seg.data.size());
                seg.tx_time = now;
                seg.retries++;
                rto_ms_ = std::min((uint64_t)10000, rto_ms_ * 2);
                if (seg.retries > 5) {
                    close_connection();
                    return;
                }
            }
        }
    }

    bool on_tun_packet(const uint8_t* ip_header, int ip_len, const uint8_t* tcp_header, int tcp_len, const uint8_t* payload, size_t payload_len) override {
        last_activity_ = get_now_ms();
        bytes_sent_ += payload_len; 
        
        const struct tcphdr* tcp = reinterpret_cast<const struct tcphdr*>(tcp_header);
        uint32_t ack_num = ntohl(tcp->ack_seq);
        uint32_t seq_num = ntohl(tcp->seq);
        
        uint32_t raw_window = ntohs(tcp->window);
        peer_window_ = (raw_window << snd_wscale_);

        if (tcp->ack) {
            uint64_t now = get_now_ms();
            if (ack_num == last_ack_num_) {
                dup_acks_++;
                if (dup_acks_ == 3) {
                    ssthresh_ = std::max((uint32_t)(bytes_in_flight_ / 2), (uint32_t)(peer_mss_ * 2));
                    cwnd_ = ssthresh_ + 3 * peer_mss_;
                    if (!unacked_queue_.empty()) {
                        SentSegment& seg = unacked_queue_.front();
                        send_raw_tcp_packet(seg.flags, seg.seq, client_seq_, seg.data.data(), seg.data.size());
                        seg.retries++; 
                    }
                } else if (dup_acks_ > 3) {
                    cwnd_ += peer_mss_;
                }
            } else {
                if (dup_acks_ >= 3) {
                    cwnd_ = ssthresh_;
                    dup_acks_ = 0;
                } else {
                    dup_acks_ = 0;
                    if (cwnd_ < ssthresh_) {
                        cwnd_ += std::min((uint32_t)payload_len, (uint32_t)peer_mss_);
                    } else {
                        cwnd_ += (peer_mss_ * peer_mss_) / cwnd_;
                    }
                }
                last_ack_num_ = ack_num;
            }

            while (!unacked_queue_.empty()) {
                SentSegment& seg = unacked_queue_.front();
                uint32_t seg_end = seg.seq + seg.len;
                if (static_cast<int32_t>(ack_num - seg_end) >= 0) {
                    if (seg.retries == 0) update_rtt(now - seg.tx_time);
                    if (bytes_in_flight_ >= seg.len) bytes_in_flight_ -= seg.len;
                    else bytes_in_flight_ = 0;
                    unacked_queue_.pop_front();
                } else break;
            }
        }

        if (tcp->syn && !tcp->ack) {
            const uint8_t* options = (const uint8_t*)(tcp_header + sizeof(struct tcphdr));
            int options_len = (tcp->doff * 4) - sizeof(struct tcphdr);
            for (int i = 0; i < options_len;) {
                uint8_t kind = options[i];
                if (kind == 0) break;
                if (kind == 1) { i++; continue; }
                if (i + 1 >= options_len) break; 
                uint8_t len = options[i + 1];
                if (len < 2) { i++; continue; } 
                if (kind == 2 && len == 4 && i + 2 < options_len) {
                    uint16_t mss_val = (options[i + 2] << 8) | options[i + 3];
                    if (mss_val > 0) peer_mss_ = mss_val;
                }
                if (kind == 3 && len == 3 && i + 2 < options_len) {
                    snd_wscale_ = options[i + 2];
                    if (snd_wscale_ > 14) snd_wscale_ = 14; 
                }
                i += len;
            }
            
            if (dst_port_ == 443) {
                 if (::zero::core::PolicyManager::instance()->is_doh_server(dst_ip_)) {
                     if (::zero::core::PolicyManager::instance()->get_doh_handling() == ::zero::core::DoHHandling::BLOCK) {
                        close_connection();
                        return true;
                     }
                 }
            }

            if (state_ == State::CLOSED) {
                client_seq_ = ntohl(tcp->seq) + 1;
                send_syn_ack();
                state_ = State::SYN_RECEIVED;
            }
            return true;
        }

        if (tcp->ack && state_ == State::SYN_RECEIVED) {
            state_ = State::ESTABLISHED;
            connect_upstream();
            return true;
        }

        if (tcp->fin) {
            client_seq_++;
            send_ack();
            close_connection();
            return true;
        }

        if (tcp->rst) {
            close_connection();
            return true;
        }

        if (payload_len > 0 && state_ == State::ESTABLISHED) {
            if (seq_num == client_seq_) {
                 process_payload(payload, payload_len);
                 while (!out_of_order_buffer_.empty()) {
                     auto it = out_of_order_buffer_.begin();
                     if (it->first == client_seq_) {
                         process_payload(it->second.data(), it->second.size());
                         out_of_order_buffer_.erase(it);
                     } else {
                         break; 
                     }
                 }
                 if (ack_pending_) send_ack(); 
                 else {
                     ack_pending_ = true;
                     ack_pending_since_ = get_now_ms();
                 }
            } else if (static_cast<int32_t>(seq_num - client_seq_) > 0) {
                if (out_of_order_buffer_.size() < 100) { 
                    ::zero::core::ScopedSegment seg;
                    seg.assign(payload, payload_len);
                    out_of_order_buffer_[seq_num] = std::move(seg);
                }
                send_ack(); 
            } else {
                send_ack();
            }
        }
        return true;
    }
    
    void process_payload(const uint8_t* payload, size_t payload_len) {
         if (payload_len > 16384) return; // Sanity Check

         // Keep alive reference for async task
         auto self = std::static_pointer_cast<TcpProxyConnection>(shared_from_this());
         
         // Optimistic Forwarding (Instant)
         write_upstream(payload, payload_len);
         if (state_ == State::CLOSED) return;

         client_seq_ += payload_len;

         if (fast_path_) return;
         
         if (!analysis_started_) {
             // Fast fail for non-TLS
             if (payload_len > 0 && payload[0] != 0x16) {
                 fast_path_ = true;
                 return;
             }
             
             analysis_started_ = true;
             
             std::vector<uint8_t> packet_copy(payload, payload + payload_len);
             
             // Offload to Worker Thread
             ::zero::core::EpollLoop::instance()->get_connection_worker_pool()->enqueue_generic([self, packet_copy]() {
                 std::string sni = ::zero::analysis::DetectionBridge::extract_sni(packet_copy);
                 
                 bool block = false;
                 if (!sni.empty()) {
                     auto res = ::zero::analysis::DetectionBridge::analyze_risk(0, 0.0f, 0, 0, 0, sni, "", 0, "");
                     auto action = ::zero::core::PolicyManager::instance()->check_flow(0, sni, self->get_dst_ip_v4(), self->get_dst_port());
                     
                     if (action == ::zero::core::Action::BLOCK) block = true;
                 }
                 
                 // Only post back if blocked
                 if (block) {
                     ::zero::core::EpollLoop::instance()->post([self]() {
                         self->reset_connection();
                     });
                 }
             });
         }
    }

    void close_connection() override {
        char dst_ip_str[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &dst_ip_, dst_ip_str, INET_ADDRSTRLEN);
        
        ::zero::jni::log_connection(
            (long)time(nullptr) * 1000, 
            uid_, 
            dst_ip_str, 
            "TCP", 
            ntohs(dst_port_), 
            bytes_sent_, 
            bytes_received_, 
            false, 
            sni_.empty() ? nullptr : sni_.c_str(),
            risk_score_,
            threat_level_
        );

        if (upstream_fd_ != -1) {
            ::zero::core::EpollLoop::instance()->removeFd(upstream_fd_);
            close(upstream_fd_);
            upstream_fd_ = -1;
        }
        state_ = State::CLOSED;
        TcpConnectionManager::instance()->remove_connection(src_ip_, src_port_, dst_ip_, dst_port_);
    }
    
    void on_upstream_data(const std::vector<uint8_t>& data) override {}

private:
    void connect_upstream() {
        auto task = new ::zero::core::ConnectionSetupTask();
        task->conn_weak = weak_from_this(); 
        task->epoll_loop_instance = ::zero::core::EpollLoop::instance();
        task->protocol = IPPROTO_TCP;
        task->is_ipv6 = false;
        task->src_ip_v4 = src_ip_;
        task->dst_ip_v4 = dst_ip_;
        task->src_port = src_port_;
        task->dst_port = dst_port_;

        ::zero::core::EpollLoop::instance()->get_connection_worker_pool()->enqueue(task);
    }

    void write_upstream(const uint8_t* data, size_t len) {
        if (upstream_fd_ == -1) {
            pending_upstream_buffer_.write(data, len);
            return;
        }
        ssize_t n = write(upstream_fd_, data, len);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                pending_upstream_buffer_.write(data, len);
            } else {
                close_connection();
            }
        } else if (static_cast<size_t>(n) < len) {
            pending_upstream_buffer_.write(data + n, len - n);
        }
    }

    void flush_upstream_buffer() {
        if (upstream_fd_ == -1 || pending_upstream_buffer_.empty()) return;
        struct iovec iov[2];
        int iov_count = pending_upstream_buffer_.get_read_vectors(iov);
        if (iov_count == 0) return;
        ssize_t n = writev(upstream_fd_, iov, iov_count);
        if (n > 0) pending_upstream_buffer_.consume(n);
    }

    void read_upstream() {
        static thread_local std::vector<uint8_t> buf_vec(65536);
        uint8_t* buf = buf_vec.data();
        size_t buf_size = buf_vec.size();
        int max_reads = 5; 
        while (max_reads-- > 0) {
            ssize_t n = read(upstream_fd_, buf, buf_size);
            if (n > 0) send_data_to_tun(buf, n);
            else {
                if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK)) close_connection();
                break;
            }
        }
    }

    void send_syn_ack() { 
        uint8_t options[] = { 0x02, 0x04, 0x05, 0x46, 0x01, 0x03, 0x03, 0x05 };
        send_tcp_packet(TH_SYN | TH_ACK, options, sizeof(options)); 
    }
    void send_ack() { 
        send_tcp_packet(TH_ACK, nullptr, 0); 
        ack_pending_ = false;
    }
    
    void send_data_to_tun(const uint8_t* data, size_t len) {
        bytes_received_ += len; 
        const size_t MSS = peer_mss_ > 0 ? peer_mss_ : 536;
        size_t sent = 0;
        if (len == 0) { send_tcp_packet(TH_ACK | TH_PUSH, nullptr, 0); return; }
        while (sent < len) {
            size_t chunk = std::min(len - sent, MSS);
            send_tcp_packet(TH_ACK | TH_PUSH, data + sent, chunk);
            sent += chunk;
        }
    }
    
    void send_rst_to_tun() { send_raw_tcp_packet(TH_RST | TH_ACK, my_seq_, client_seq_, nullptr, 0); }

    void send_tcp_packet(uint8_t flags, const uint8_t* payload, size_t payload_len) {
        uint32_t seq_len = payload_len;
        if (flags & (TH_SYN | TH_FIN)) seq_len++;
        
        send_raw_tcp_packet(flags, my_seq_, client_seq_, payload, payload_len);
        if (seq_len > 0) {
            SentSegment seg;
            seg.seq = my_seq_;
            seg.len = seq_len;
            seg.tx_time = get_now_ms();
            seg.flags = flags;
            if (payload && payload_len > 0) seg.data.assign(payload, payload_len);
            seg.retries = 0;
            unacked_queue_.push_back(std::move(seg));
            my_seq_ += seq_len;
        }
    }
    
    void send_raw_tcp_packet(uint8_t flags, uint32_t seq, uint32_t ack, const uint8_t* payload, size_t payload_len);

    void update_rtt(uint64_t measured_rtt) {
        if (srtt_ == 0) {
            srtt_ = measured_rtt;
            rttvar_ = measured_rtt / 2;
        } else {
            int64_t delta = (int64_t)measured_rtt - (int64_t)srtt_;
            srtt_ += delta / 8;
            if (delta < 0) delta = -delta;
            rttvar_ += (delta - (int64_t)rttvar_) / 4;
        }
        rto_ms_ = srtt_ + 4 * rttvar_;
        if (rto_ms_ < 200) rto_ms_ = 200;
        if (rto_ms_ > 3000) rto_ms_ = 3000; 
    }
};

static uint32_t sum_words(const void* data, int len) {
    const uint16_t* ptr = static_cast<const uint16_t*>(data);
    uint32_t sum = 0;
    while (len > 1) { sum += *ptr++; len -= 2; }
    if (len > 0) { sum += *reinterpret_cast<const uint8_t*>(ptr); }
    return sum;
}

void TcpProxyConnection::send_raw_tcp_packet(uint8_t flags, uint32_t seq, uint32_t ack, const uint8_t* payload, size_t payload_len) {
    if (!tun_write_cb_) return;
    size_t total_len = sizeof(struct iphdr) + sizeof(struct tcphdr) + payload_len;
    if (total_len > 2048) return;
    uint8_t packet[2048];
    
    struct iphdr* ip = reinterpret_cast<struct iphdr*>(packet);
    ip->ihl = 5; ip->version = 4; ip->tos = 0; ip->tot_len = htons(total_len);
    ip->id = 0; ip->frag_off = 0; ip->ttl = 64; ip->protocol = IPPROTO_TCP;
    ip->saddr = dst_ip_; ip->daddr = src_ip_;
    ip->check = 0; ip->check = checksum(ip, sizeof(struct iphdr)); 

    struct tcphdr* tcp = reinterpret_cast<struct tcphdr*>(packet + (ip->ihl * 4));
    uint8_t* data_ptr = packet + (ip->ihl * 4) + sizeof(struct tcphdr);

    tcp->source = dst_port_; tcp->dest = src_port_; tcp->seq = htonl(seq);
    tcp->ack_seq = htonl(ack); tcp->doff = 5; 
    tcp->fin = (flags & TH_FIN) ? 1 : 0; tcp->syn = (flags & TH_SYN) ? 1 : 0;
    tcp->rst = (flags & TH_RST) ? 1 : 0; tcp->psh = (flags & TH_PUSH) ? 1 : 0;
    tcp->ack = (flags & TH_ACK) ? 1 : 0; tcp->urg = 0; 
    
    size_t buffer_cap = pending_upstream_buffer_.capacity();
    size_t buffer_size = pending_upstream_buffer_.size();
    size_t free_space = buffer_cap - buffer_size;
    if (free_space > 65535U << rcv_wscale_) free_space = 65535U << rcv_wscale_;
    tcp->window = htons((uint16_t)(free_space >> rcv_wscale_));
    
    tcp->check = 0; tcp->urg_ptr = 0;
    if (payload && payload_len > 0) memcpy(data_ptr, payload, payload_len);

    PseudoHeader ph{static_cast<uint32_t>(ip->saddr), static_cast<uint32_t>(ip->daddr), 0, IPPROTO_TCP, htons((uint16_t)(sizeof(struct tcphdr) + payload_len))};
    uint32_t sum = sum_words(&ph, sizeof(ph));
    sum += sum_words(tcp, sizeof(struct tcphdr));
    if (payload && payload_len > 0) sum += sum_words(payload, payload_len);
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    tcp->check = ~sum;

    tun_write_cb_(packet, total_len);
}

// Manager Implementation
static TcpConnectionManager* g_manager = nullptr;
TcpConnectionManager* TcpConnectionManager::instance() {
    if (!g_manager) g_manager = new TcpConnectionManager();
    return g_manager;
}
void TcpConnectionManager::set_tun_write_callback(TunWriteCallback cb) { tun_write_cb_ = cb; }
TcpConnectionManager::TcpKey TcpConnectionManager::make_key(uint32_t src_ip, uint16_t src_port, uint32_t dst_ip, uint16_t dst_port) {
    if (src_ip < dst_ip || (src_ip == dst_ip && src_port < dst_port)) return {src_ip, dst_ip, src_port, dst_port};
    else return {dst_ip, src_ip, dst_port, src_port};
}

void TcpConnectionManager::evict_oldest_connection() {
    uint64_t global_oldest_time = -1;
    TcpKey global_oldest_key{};
    bool found_any = false;
    size_t target_shard = 0;

    for (size_t i = 0; i < NUM_SHARDS; ++i) {
        std::unique_lock<std::mutex> lock(shards_[i].mutex);
        for (const auto& pair : shards_[i].connections) {
            uint64_t t = pair.second->last_activity();
            if (t < global_oldest_time) {
                global_oldest_time = t;
                global_oldest_key = pair.first;
                target_shard = i;
                found_any = true;
            }
        }
    }
    if (found_any) {
        std::lock_guard<std::mutex> lock(shards_[target_shard].mutex);
        auto it = shards_[target_shard].connections.find(global_oldest_key);
        if (it != shards_[target_shard].connections.end()) shards_[target_shard].connections.erase(it);
    }
}

::zero::tcp::TcpConnection* TcpConnectionManager::create_connection(uint32_t s, uint16_t sp, uint32_t d, uint16_t dp) {
    if (::zero::core::EpollLoop::instance()->get_active_connections() > 500) evict_oldest_connection();
    TcpKey key = make_key(s, sp, d, dp);
    size_t idx = get_shard_index(key);
    std::lock_guard<std::mutex> lock(shards_[idx].mutex);
    if (shards_[idx].connections.count(key)) return shards_[idx].connections[key].get();

    auto conn = std::make_shared<TcpProxyConnection>(s, sp, d, dp);
    conn->set_tun_write_callback(tun_write_cb_);
    shards_[idx].connections[key] = conn;
    return conn.get();
}
    
::zero::tcp::TcpConnection* TcpConnectionManager::get_connection(uint32_t s, uint16_t sp, uint32_t d, uint16_t dp) {
    TcpKey key = make_key(s, sp, d, dp);
    size_t idx = get_shard_index(key);
    std::lock_guard<std::mutex> lock(shards_[idx].mutex);
    auto it = shards_[idx].connections.find(key);
    return (it != shards_[idx].connections.end()) ? it->second.get() : nullptr;
}
    
void TcpConnectionManager::remove_connection(uint32_t s, uint16_t sp, uint32_t d, uint16_t dp) {
    TcpKey key = make_key(s, sp, d, dp);
    size_t idx = get_shard_index(key);
    std::lock_guard<std::mutex> lock(shards_[idx].mutex);
    shards_[idx].connections.erase(key);
}
    
void TcpConnectionManager::cleanup_closed_connections() {
    uint64_t now = get_now_ms();
    uint64_t timeout = 1800000; 
    for (size_t i = 0; i < NUM_SHARDS; ++i) {
        std::lock_guard<std::mutex> lock(shards_[i].mutex);
        auto& map = shards_[i].connections;
        for (auto it = map.begin(); it != map.end(); ) {
            it->second.get()->check_timeouts();
            if (it->second.get()->is_closed() || (now - it->second.get()->last_activity() > timeout)) it = map.erase(it);
            else ++it;
        }
    }
}

void TcpConnectionManager::reset_all_connections() {
    for (size_t i = 0; i < NUM_SHARDS; ++i) {
        std::lock_guard<std::mutex> lock(shards_[i].mutex);
        for (auto& pair : shards_[i].connections) pair.second->reset_connection();
        shards_[i].connections.clear();
    }
}

uint16_t checksum(const void* data, int len) {
    const uint16_t* ptr = static_cast<const uint16_t*>(data);
    uint32_t sum = 0;
    while (len > 1) { sum += *ptr++; len -= 2; }
    if (len > 0) { sum += *reinterpret_cast<const uint8_t*>(ptr); }
    while (sum >> 16) { sum = (sum & 0xFFFF) + (sum >> 16); }
    return ~sum;
}
}
}