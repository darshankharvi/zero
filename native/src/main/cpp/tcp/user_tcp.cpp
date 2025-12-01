#include "user_tcp.h"
#include "../core/epoll_loop.h"
#include "../core/garbage_collector.h"
#include "../jni/vpn_protector.h"
#include "../core/policy_manager.h"
#include "../analysis/detection_bridge.h"
#include "../core/circular_buffer.h"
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

#define LOG_TAG "ZeroUserTcp"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

namespace zero {
namespace tcp {

// Forward declarations
uint16_t checksum(const void* data, int len);
uint64_t get_now_ms();
bool match_ip_v4(const std::string& rule_val, uint32_t target_ip);

// Helper to get current time in milliseconds
uint64_t get_now_ms() {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

// Full implementation of TcpProxyConnection
class TcpProxyConnection : public TcpConnection {
public:
    TcpProxyConnection(uint32_t src_ip, uint16_t src_port, uint32_t dst_ip, uint16_t dst_port)
        : src_ip_(src_ip), src_port_(src_port), dst_ip_(dst_ip), dst_port_(dst_port), pending_upstream_buffer_(64 * 1024), state_(State::PENDING_SETUP) {
        my_seq_ = 1000;
        client_seq_ = 0;
        last_activity_ = get_now_ms();
        srtt_ = 0;
        rttvar_ = 0;
        rto_ms_ = 1000; // Conservative start
        peer_window_ = 65535; // Default unscaled
        analysis_complete_ = false;
        bytes_sent_ = 0;
        bytes_received_ = 0;
        rcv_wscale_ = 6; // 64KB Buffer -> ~ Shift 6 is reasonable (allows 4MB window advertisements technically)
        snd_wscale_ = 0; // Default 0 until negotiated
        zero::core::EpollLoop::instance()->increment_connections();
    }

    ~TcpProxyConnection() {
        zero::core::EpollLoop::instance()->decrement_connections();
        if (upstream_fd_ != -1) close(upstream_fd_);
    }

    // NativeVpnConnection implementations
    void complete_setup(zero::core::ConnectionSetupResult result, int upstream_fd, int resolved_uid) override {
        if (result == zero::core::ConnectionSetupResult::SUCCESS || result == zero::core::ConnectionSetupResult::TCP_CONNECT_IN_PROGRESS) {
            this->uid_ = resolved_uid;
            this->upstream_fd_ = upstream_fd;
            this->state_ = State::ESTABLISHED;
            
            // Add to EpollLoop
            zero::core::EpollLoop::instance()->addFd(upstream_fd_, EPOLLIN | EPOLLOUT | EPOLLET, [this](uint32_t events) {
                last_activity_ = get_now_ms();
                if (events & EPOLLOUT) flush_upstream_buffer();
                if (events & EPOLLIN) read_upstream();
                if (events & (EPOLLERR | EPOLLHUP)) close_connection();
            });

            // Flush any buffered data that arrived before setup completed
            flush_upstream_buffer();

        } else {
            // Log block reason if it's a policy block
            if (result == zero::core::ConnectionSetupResult::POLICY_BLOCKED) {
                char dst_ip_str[INET_ADDRSTRLEN];
                inet_ntop(AF_INET, &dst_ip_, dst_ip_str, INET_ADDRSTRLEN);
                zero::jni::log_connection((long)time(nullptr) * 1000, resolved_uid, dst_ip_str, "TCP", ntohs(dst_port_), 0, 0, true);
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

    void check_timeouts() override {
        if (unacked_queue_.empty()) return;
        uint64_t now = get_now_ms();
        for (auto& seg : unacked_queue_) {
            if (now - seg.tx_time > rto_ms_) {
                LOGI("Retransmitting seq=%u len=%u retry=%d RTO=%llu", seg.seq, seg.len, seg.retries, (unsigned long long)rto_ms_);
                send_raw_tcp_packet(seg.flags, seg.seq, client_seq_, seg.data.data(), seg.data.size());
                seg.tx_time = now;
                seg.retries++;
                // Exponential backoff for retransmission, but cap it
                rto_ms_ = std::min((uint64_t)10000, rto_ms_ * 2);
                if (seg.retries > 5) {
                    close_connection();
                    return;
                }
            }
        }
    }

    // ... (previous code)

    bool on_tun_packet(const uint8_t* ip_header, int ip_len, const uint8_t* tcp_header, int tcp_len, const uint8_t* payload, size_t payload_len) override {
        last_activity_ = get_now_ms();
        bytes_sent_ += payload_len; // From App perspective, this is sent BY the app (received by VPN)
        
        const struct tcphdr* tcp = reinterpret_cast<const struct tcphdr*>(tcp_header);
        uint32_t ack_num = ntohl(tcp->ack_seq);
        uint32_t seq_num = ntohl(tcp->seq);
        
        // Apply Window Scaling: RFC 1323
        // The window field in the header is 16-bit. We must left-shift it by the negotiated scale factor.
        uint32_t raw_window = ntohs(tcp->window);
        peer_window_ = (raw_window << snd_wscale_);

        // ... (logging)

        if (tcp->ack) {
            uint64_t now = get_now_ms();
            
            // Fast Retransmit Logic
            if (ack_num == last_ack_num_) {
                dup_acks_++;
                if (dup_acks_ == 3) {
                    if (!unacked_queue_.empty()) {
                        SentSegment& seg = unacked_queue_.front();
                        LOGI("Fast Retransmit Triggered for Seq=%u", seg.seq);
                        send_raw_tcp_packet(seg.flags, seg.seq, client_seq_, seg.data.data(), seg.data.size());
                        // Don't backoff RTO for fast retransmit, but might want to mark as retransmitted
                        seg.retries++; 
                    }
                }
            } else {
                dup_acks_ = 0;
                last_ack_num_ = ack_num;
            }

            while (!unacked_queue_.empty()) {
                SentSegment& seg = unacked_queue_.front();
                uint32_t seg_end = seg.seq + seg.len;
                if (static_cast<int32_t>(ack_num - seg_end) >= 0) {
                    // Valid ACK for this segment
                    if (seg.retries == 0) {
                        // Only update RTT for non-retransmitted segments (Karn's Algorithm)
                        update_rtt(now - seg.tx_time);
                    }
                    unacked_queue_.pop_front();
                } else break;
            }
        }

        if (tcp->syn && !tcp->ack) {
             // Advanced Protocol Checks
            const uint8_t* options = (const uint8_t*)(tcp_header + sizeof(struct tcphdr));
            int options_len = (tcp->doff * 4) - sizeof(struct tcphdr);
            for (int i = 0; i < options_len;) {
                uint8_t kind = options[i];
                if (kind == 0) break;
                if (kind == 1) { i++; continue; }
                if (i + 1 >= options_len) break; // Malformed
                uint8_t len = options[i + 1];
                if (len < 2) { i++; continue; } // Malformed option length

                if (kind == 30) { // MPTCP
                     // Ignore MPTCP
                }
                if (kind == 2 && len == 4 && i + 2 < options_len) { // MSS
                    uint16_t mss_val = (options[i + 2] << 8) | options[i + 3];
                    if (mss_val > 0) {
                        peer_mss_ = mss_val;
                        LOGI("Peer MSS: %d", peer_mss_);
                    }
                }
                if (kind == 3 && len == 3 && i + 2 < options_len) { // Window Scale
                    snd_wscale_ = options[i + 2];
                    if (snd_wscale_ > 14) snd_wscale_ = 14; // Max allowed
                    LOGI("Peer Window Scale: %d", snd_wscale_);
                }
                i += len;
            }
            
            // DoH check (IP-based)
            if (dst_port_ == 443) {
                 // Delegate to PolicyManager for DoH IP checking
                 if (zero::core::PolicyManager::instance()->is_doh_server(dst_ip_)) {
                     if (zero::core::PolicyManager::instance()->get_doh_handling() == zero::core::DoHHandling::BLOCK) {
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
            // If we have buffered data, we might want to process it, but FIN usually implies end of stream.
            // For simplicity, we accept FIN and close. 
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
                 // In-order packet
                 process_payload(payload, payload_len);
                 
                 // Check for buffered out-of-order packets
                 while (!out_of_order_buffer_.empty()) {
                     auto it = out_of_order_buffer_.begin();
                     if (it->first == client_seq_) {
                         process_payload(it->second.data(), it->second.size());
                         out_of_order_buffer_.erase(it);
                     } else {
                         break; // Still a gap
                     }
                 }
                 send_ack();
            } else if (static_cast<int32_t>(seq_num - client_seq_) > 0) {
                // Out-of-order (future packet). Buffer it.
                LOGI("Out-of-order packet: Seq=%u Expected=%u", seq_num, client_seq_);
                if (out_of_order_buffer_.size() < 100) { // Prevent DoS
                    out_of_order_buffer_[seq_num] = std::vector<uint8_t>(payload, payload + payload_len);
                }
                // Send ACK for expected sequence to trigger fast retransmit
                send_ack(); 
            } else {
                // Duplicate / Old packet
                send_ack();
            }
        }
        return true;
    }
    
    void process_payload(const uint8_t* payload, size_t payload_len) {
         // OPTIMIZATION: Only analyze the first data packet (Client Hello)
         if (!analysis_complete_) {
             // Append new payload to the existing buffer
             analysis_buffer_.insert(analysis_buffer_.end(), payload, payload + payload_len);
             
             // If we have too much data and still no SNI, give up to prevent DoS
             if (analysis_buffer_.size() > 16384) { // 16KB limit for handshake
                 analysis_complete_ = true;
                 analysis_buffer_.clear(); // Free memory
             } else {
                 std::string sni = zero::analysis::DetectionBridge::extract_sni(analysis_buffer_);
                 if (!sni.empty()) {
                     // SNI Found!
                     auto action = zero::core::PolicyManager::instance()->check_flow(0, sni, dst_ip_, dst_port_);
                     if (action == zero::core::Action::BLOCK) {
                         close_connection();
                         return;
                     }
                     analysis_complete_ = true;
                     analysis_buffer_.clear();
                 } else {
                     // SNI not found yet. 
                     // Heuristic: Is this definitely NOT a ClientHello?
                     // If buffer is large enough (>100 bytes) and not TLS handshake record (0x16), give up.
                     if (analysis_buffer_.size() > 5 && analysis_buffer_[0] != 0x16) {
                         // Not TLS. Maybe HTTP? Try Host header.
                         // extract_sni handles HTTP host too. If it failed, it's likely raw TCP or encrypted garbage.
                         // Just stop analyzing.
                         analysis_complete_ = true;
                         analysis_buffer_.clear();
                     } else {
                         // It looks like TLS but partial. Wait for more data.
                         // DO NOT forward upstream yet if we want strict blocking.
                         // BUT blocking upstream write might timeout the handshake if we wait too long.
                         // For a proxy, we usually can forward and RST later if we detect bad SNI.
                         // However, strict blocking requires holding.
                         // Given this is a VPN on a mobile device, let's forward anyway to be fast,
                         // and issue a RST if we detect a violation later (Optimistic/Reactive Security).
                         // This matches the behavior of many transparent proxies.
                         // "Hold until complete" is safer but latency-heavy.
                         // Let's stick to "Reactive": forward now, but keep buffering for analysis.
                     }
                 }
             }
         }
         
         client_seq_ += payload_len;
         write_upstream(payload, payload_len);
    }

    void close_connection() override {
        // ... (rest of close_connection)

        
        // Log the connection
        char src_ip_str[INET_ADDRSTRLEN];
        char dst_ip_str[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &src_ip_, src_ip_str, INET_ADDRSTRLEN);
        inet_ntop(AF_INET, &dst_ip_, dst_ip_str, INET_ADDRSTRLEN);
        
        // Timestamp is roughly now. Protocol TCP is "TCP".
        // We use the cached uid_. If it wasn't resolved (e.g. closed before connect), it might be 0 or -1.
        zero::jni::log_connection(
            (long)time(nullptr) * 1000, 
            uid_, 
            dst_ip_str, 
            "TCP", 
            ntohs(dst_port_), 
            bytes_sent_, 
            bytes_received_, 
            false // Blocked status is handled by policy check return, here we assume allowed if we got this far or partial.
                  // Ideally we'd pass 'blocked' if we closed due to block. 
                  // For now, we log completed flows.
        );

        if (upstream_fd_ != -1) {
            zero::core::EpollLoop::instance()->removeFd(upstream_fd_);
            close(upstream_fd_);
            upstream_fd_ = -1;
        }
        state_ = State::CLOSED;
        TcpConnectionManager::instance()->remove_connection(src_ip_, src_port_, dst_ip_, dst_port_);
    }
    
    void on_upstream_data(const std::vector<uint8_t>& data) override {}

private:
    enum class State { CLOSED, PENDING_SETUP, SYN_RECEIVED, ESTABLISHED, FIN_WAIT, CLOSE_WAIT };

    struct SentSegment {
        uint32_t seq;
        uint32_t len;
        uint64_t tx_time;
        uint8_t flags;
        std::vector<uint8_t> data;
        int retries;
    };
    
    bool analysis_complete_;
    uint64_t bytes_sent_;
    uint64_t bytes_received_;
    int uid_ = -1;

    void connect_upstream() {
        auto task = new zero::core::ConnectionSetupTask();
        task->conn_weak = weak_from_this(); // Use weak_ptr
        task->epoll_loop_instance = zero::core::EpollLoop::instance();
        task->protocol = IPPROTO_TCP;
        task->is_ipv6 = false;
        task->src_ip_v4 = src_ip_;
        task->dst_ip_v4 = dst_ip_;
        task->src_port = src_port_;
        task->dst_port = dst_port_;

        zero::core::EpollLoop::instance()->get_connection_worker_pool()->enqueue(task);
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
        if (n > 0) {
            pending_upstream_buffer_.consume(n);
        }
    }

    void read_upstream() {
        // Enterprise Optimization: Use thread_local buffer to avoid large stack allocation (64KB)
        // while maintaining high throughput capabilities.
        static thread_local std::vector<uint8_t> buf_vec(65536);
        uint8_t* buf = buf_vec.data();
        size_t buf_size = buf_vec.size();

        int max_reads = 5; // Adjusted max_reads since buffer is larger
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
        uint8_t options[] = {
            0x02, 0x04, 0x05, 0x46, // MSS 1350
            0x01,                   // NOP
            0x03, 0x03, 0x05        // Window Scale 5 (Shift 5)
        };
        send_tcp_packet(TH_SYN | TH_ACK, options, sizeof(options)); 
    }
    void send_ack() { send_tcp_packet(TH_ACK, nullptr, 0); }
    
    void send_data_to_tun(const uint8_t* data, size_t len) {
        bytes_received_ += len; // From App perspective, this is received BY the app (sent by server)
        const size_t MSS = peer_mss_ > 0 ? peer_mss_ : 536;
        size_t sent = 0;
        if (len == 0) {
             send_tcp_packet(TH_ACK | TH_PUSH, nullptr, 0);
             return;
        }
        while (sent < len) {
            size_t chunk = std::min(len - sent, MSS);
            send_tcp_packet(TH_ACK | TH_PUSH, data + sent, chunk);
            sent += chunk;
        }
    }
    
    void send_rst_to_tun() { send_raw_tcp_packet(TH_RST | TH_ACK, my_seq_, client_seq_, nullptr, 0); }

    void send_tcp_packet(uint8_t flags, const uint8_t* payload, size_t payload_len) {
        // Removed silent drop check (peer_window_ < payload_len)
        uint32_t seq_len = payload_len;
        if (flags & (TH_SYN | TH_FIN)) seq_len++;
        send_raw_tcp_packet(flags, my_seq_, client_seq_, payload, payload_len);
        if (seq_len > 0) {
            SentSegment seg;
            seg.seq = my_seq_;
            seg.len = seq_len;
            seg.tx_time = get_now_ms();
            seg.flags = flags;
            if (payload && payload_len > 0) seg.data.assign(payload, payload + payload_len);
            seg.retries = 0;
            unacked_queue_.push_back(seg);
            my_seq_ += seq_len;
        }
    }
    
    void send_raw_tcp_packet(uint8_t flags, uint32_t seq, uint32_t ack, const uint8_t* payload, size_t payload_len);

    uint32_t src_ip_, dst_ip_;
    uint16_t src_port_, dst_port_;
    uint32_t my_seq_, client_seq_;
    uint32_t last_ack_num_ = 0;
    int dup_acks_ = 0;
    uint16_t peer_mss_ = 1350; // Default safely
    State state_;
    int upstream_fd_ = -1;
    zero::core::CircularBuffer pending_upstream_buffer_;
    uint64_t last_activity_;
    std::deque<SentSegment> unacked_queue_;
    std::map<uint32_t, std::vector<uint8_t>> out_of_order_buffer_;
    std::vector<uint8_t> analysis_buffer_; // Buffer for handshake analysis
    uint64_t rto_ms_, srtt_, rttvar_;
    uint32_t peer_window_;
    uint8_t snd_wscale_ = 0;
    uint8_t rcv_wscale_ = 0;

    void update_rtt(uint64_t measured_rtt) {
        if (srtt_ == 0) {
            srtt_ = measured_rtt;
            rttvar_ = measured_rtt / 2;
        } else {
            // Jacobson's Algorithm
            // delta = measured_rtt - srtt
            // srtt = srtt + delta / 8
            // rttvar = rttvar + (|delta| - rttvar) / 4
            
            int64_t delta = (int64_t)measured_rtt - (int64_t)srtt_;
            srtt_ += delta / 8;
            
            if (delta < 0) delta = -delta;
            rttvar_ += (delta - (int64_t)rttvar_) / 4;
        }
        
        // RTO = SRTT + 4 * RTTVAR
        rto_ms_ = srtt_ + 4 * rttvar_;
        
        // Clamp RTO
        if (rto_ms_ < 200) rto_ms_ = 200;
        if (rto_ms_ > 3000) rto_ms_ = 3000; // Don't wait too long on mobile
    }
};

// Helper to sum 16-bit words
static uint32_t sum_words(const void* data, int len) {
    const uint16_t* ptr = static_cast<const uint16_t*>(data);
    uint32_t sum = 0;
    while (len > 1) {
        sum += *ptr++;
        len -= 2;
    }
    if (len > 0) {
        sum += *reinterpret_cast<const uint8_t*>(ptr);
    }
    return sum;
}

void TcpProxyConnection::send_raw_tcp_packet(uint8_t flags, uint32_t seq, uint32_t ack, const uint8_t* payload, size_t payload_len) {
    if (!tun_write_cb_) return;
    size_t total_len = sizeof(struct iphdr) + sizeof(struct tcphdr) + payload_len;
    
    if (total_len > 2048) {
         LOGE("Packet too large for stack buffer: %zu", total_len);
         return;
    }
    uint8_t packet[2048];
    
    struct iphdr* ip = reinterpret_cast<struct iphdr*>(packet);
    ip->ihl = 5; ip->version = 4; ip->tos = 0; ip->tot_len = htons(total_len);
    ip->id = 0; ip->frag_off = 0; ip->ttl = 64; ip->protocol = IPPROTO_TCP;
    ip->saddr = dst_ip_; ip->daddr = src_ip_;
    ip->check = 0; 
    ip->check = checksum(ip, sizeof(struct iphdr)); 

    struct tcphdr* tcp = reinterpret_cast<struct tcphdr*>(packet + (ip->ihl * 4));
    uint8_t* data_ptr = packet + (ip->ihl * 4) + sizeof(struct tcphdr);

    tcp->source = dst_port_; tcp->dest = src_port_; tcp->seq = htonl(seq);
    tcp->ack_seq = htonl(ack); tcp->doff = 5; 
    tcp->fin = (flags & TH_FIN) ? 1 : 0; tcp->syn = (flags & TH_SYN) ? 1 : 0;
    tcp->rst = (flags & TH_RST) ? 1 : 0; tcp->psh = (flags & TH_PUSH) ? 1 : 0;
    tcp->ack = (flags & TH_ACK) ? 1 : 0; tcp->urg = 0; 
    
    // Window Calculation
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
    if (payload && payload_len > 0) {
        sum += sum_words(payload, payload_len);
    }
    
    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    tcp->check = ~sum;

    tun_write_cb_(packet, total_len);
}

// ... Manager implementation follows ...
static TcpConnectionManager* g_manager = nullptr;
TcpConnectionManager* TcpConnectionManager::instance() {
    if (!g_manager) g_manager = new TcpConnectionManager();
    return g_manager;
}
void TcpConnectionManager::set_tun_write_callback(TunWriteCallback cb) { tun_write_cb_ = cb; }
TcpConnectionManager::TcpKey TcpConnectionManager::make_key(uint32_t src_ip, uint16_t src_port, uint32_t dst_ip, uint16_t dst_port) {
    if (src_ip < dst_ip || (src_ip == dst_ip && src_port < dst_port)) {
        return {src_ip, dst_ip, src_port, dst_port};
    } else {
        return {dst_ip, src_ip, dst_port, src_port};
    }
}

void TcpConnectionManager::evict_oldest_connection() {

    std::lock_guard<std::mutex> lock(mutex_);

    if (connections_.empty()) return;



    TcpKey oldest_key = connections_.begin()->first;

    uint64_t oldest_time = -1; // Max uint64



    for (const auto& pair : connections_) {

        uint64_t t = pair.second->last_activity();

        if (t < oldest_time) {

            oldest_time = t;

            oldest_key = pair.first;

        }

    }

    

    LOGI("Evicting oldest TCP connection to free space.");

    auto it = connections_.find(oldest_key);

    if (it != connections_.end()) {
        // Simply erasing the shared_ptr is sufficient. 
        // The destructor of TcpProxyConnection will be called when the last reference (this one) is gone.
        // Note: If EpollLoop holds a weak_ptr or if the connection is in a callback, shared_ptr handles safety.
        connections_.erase(it);
    }

}



TcpConnection* TcpConnectionManager::create_connection(uint32_t s, uint16_t sp, uint32_t d, uint16_t dp) {
    std::lock_guard<std::mutex> lock(mutex_);

    if (zero::core::EpollLoop::instance()->get_active_connections() > 500) {
        TcpKey oldest_key = connections_.begin()->first;
        uint64_t oldest_time = -1;
        bool found = false;

        for (const auto& pair : connections_) {
            uint64_t t = pair.second->last_activity();
            if (t < oldest_time) {
                oldest_time = t;
                oldest_key = pair.first;
                found = true;
            }
        }
        
        if (found) {
            LOGI("Evicting oldest TCP connection (inline).");
            connections_.erase(oldest_key);
        }
    }

    TcpKey key = make_key(s, sp, d, dp);
    if (connections_.count(key)) return connections_[key].get();

    auto conn = std::make_shared<TcpProxyConnection>(s, sp, d, dp);
    conn->set_tun_write_callback(tun_write_cb_);
    connections_[key] = conn;
    return conn.get();
}
    
TcpConnection* TcpConnectionManager::get_connection(uint32_t s, uint16_t sp, uint32_t d, uint16_t dp) {
    std::lock_guard<std::mutex> lock(mutex_);
    TcpKey key = make_key(s, sp, d, dp);
    auto it = connections_.find(key);
    return (it != connections_.end()) ? it->second.get() : nullptr;
}
    
void TcpConnectionManager::remove_connection(uint32_t s, uint16_t sp, uint32_t d, uint16_t dp) {
    std::lock_guard<std::mutex> lock(mutex_);
    TcpKey key = make_key(s, sp, d, dp);
    connections_.erase(key);
}
    
void TcpConnectionManager::cleanup_closed_connections() {
    std::lock_guard<std::mutex> lock(mutex_);
    uint64_t now = get_now_ms();
    uint64_t timeout = 1800000; // 30 Minutes

    for (auto it = connections_.begin(); it != connections_.end(); ) {
        it->second.get()->check_timeouts();
        if (it->second.get()->is_closed() || (now - it->second.get()->last_activity() > timeout)) {
            it = connections_.erase(it);
        } else {
            ++it;
        }
    }
}

void TcpConnectionManager::reset_all_connections() {
    std::lock_guard<std::mutex> lock(mutex_);
    
    LOGI("Resetting all TCP connections. Count: %zu", connections_.size());
    for (auto& pair : connections_) {
        pair.second->reset_connection();
    }
    connections_.clear();
}
// Definition of the checksum function moved from top
uint16_t checksum(const void* data, int len) {
    const uint16_t* ptr = static_cast<const uint16_t*>(data);
    uint32_t sum = 0;
    while (len > 1) {
        sum += *ptr++;
        len -= 2;
    }
    if (len > 0) {
        sum += *reinterpret_cast<const uint8_t*>(ptr);
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    return ~sum;
}
bool match_ip_v4(const std::string& rule_val, uint32_t target_ip) {
    size_t slash = rule_val.find('/');
    std::string ip_part = rule_val;
    int prefix_len = 32;
    if (slash != std::string::npos) {
        ip_part = rule_val.substr(0, slash);
        try { prefix_len = std::stoi(rule_val.substr(slash + 1)); } catch (...) { return false; }
    }
    struct in_addr addr;
    if (inet_pton(AF_INET, ip_part.c_str(), &addr) != 1) return false;
    uint32_t rule_ip_net = ntohl(addr.s_addr);
    uint32_t target_ip_net = ntohl(target_ip);
    if (prefix_len == 0) return true;
    if (prefix_len >= 32) return rule_ip_net == target_ip_net;
    uint32_t mask = ~((1U << (32 - prefix_len)) - 1);
    return (rule_ip_net & mask) == (target_ip_net & mask);
}
}
}
