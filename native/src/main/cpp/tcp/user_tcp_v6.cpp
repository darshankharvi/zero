#include "user_tcp_v6.h"
#include "../core/epoll_loop.h"
#include "../core/garbage_collector.h"
#include "../jni/vpn_protector.h"
#include "../core/policy_manager.h"
#include "../core/circular_buffer.h"
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <netinet/in.h>
#include <netinet/ip6.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <cstring>
#include <android/log.h>
#include <cerrno>
#include <ctime>
#include <algorithm>
#include "../analysis/detection_bridge.h"

#define LOG_TAG "ZeroUserTcpV6"
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)

namespace zero {
namespace tcp {

extern uint64_t get_now_ms(); // Helper from user_tcp.cpp

struct PseudoHeaderV6 {
    struct in6_addr src;
    struct in6_addr dst;
    uint32_t len;
    uint8_t zero[3];
    uint8_t next_header;
};

uint16_t checksum_v6(const void* data, int len) {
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

TcpProxyConnectionV6::TcpProxyConnectionV6(const struct in6_addr& src_ip, uint16_t src_port, const struct in6_addr& dst_ip, uint16_t dst_port)
    : src_ip_(src_ip), src_port_(src_port), dst_ip_(dst_ip), dst_port_(dst_port), pending_upstream_buffer_(64 * 1024), state_(State::PENDING_SETUP) {
    my_seq_ = 1000;
    client_seq_ = 0;
    last_activity_ = get_now_ms();
    srtt_ = 0;
    rttvar_ = 0;
    rto_ms_ = 1000; // Conservative start
    peer_window_ = 65535;
    analysis_complete_ = false; 
    bytes_sent_ = 0;
    bytes_received_ = 0;
    rcv_wscale_ = 6; // 64KB Buffer -> ~ Shift 6
    snd_wscale_ = 0;
    peer_mss_ = 1350;
    last_ack_num_ = 0;
    dup_acks_ = 0;
    uid_ = -1; 
    zero::core::EpollLoop::instance()->increment_connections();
}

TcpProxyConnectionV6::~TcpProxyConnectionV6() {
    zero::core::EpollLoop::instance()->decrement_connections();
    if (upstream_fd_ != -1) close(upstream_fd_);
}

// NativeVpnConnection implementations
void TcpProxyConnectionV6::complete_setup(zero::core::ConnectionSetupResult result, int upstream_fd, int resolved_uid) {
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
            char dst_ip_str[INET6_ADDRSTRLEN];
            inet_ntop(AF_INET6, &dst_ip_, dst_ip_str, INET6_ADDRSTRLEN);
            zero::jni::log_connection((long)time(nullptr) * 1000, resolved_uid, dst_ip_str, "TCPv6", ntohs(dst_port_), 0, 0, true);
        }
        close_connection();
    }
}

int TcpProxyConnectionV6::get_protocol() const { return IPPROTO_TCP; }
uint32_t TcpProxyConnectionV6::get_src_ip_v4() const { return 0; } // Not applicable for IPv6
uint32_t TcpProxyConnectionV6::get_dst_ip_v4() const { return 0; } // Not applicable for IPv6
void TcpProxyConnectionV6::get_src_ip_v6(in6_addr& out) const { out = src_ip_; }
void TcpProxyConnectionV6::get_dst_ip_v6(in6_addr& out) const { out = dst_ip_; }
uint16_t TcpProxyConnectionV6::get_src_port() const { return src_port_; }
uint16_t TcpProxyConnectionV6::get_dst_port() const { return dst_port_; }

void TcpProxyConnectionV6::check_timeouts() {
    if (unacked_queue_.empty()) return;
    
    uint64_t now = get_now_ms();
    for (auto& seg : unacked_queue_) {
        if (now - seg.tx_time > rto_ms_) {
            send_raw_tcp_packet(seg.flags, seg.seq, client_seq_, seg.data.data(), seg.data.size());
            seg.tx_time = now;
            seg.retries++;
            rto_ms_ = std::min((uint64_t)3000, rto_ms_ * 2);
            
            if (seg.retries > 5) {
                close_connection();
                return;
            }
        }
    }
}

bool TcpProxyConnectionV6::on_tun_packet(const uint8_t* ip_header, int ip_len, const uint8_t* tcp_header, int tcp_len, const uint8_t* payload, size_t payload_len) {
    last_activity_ = get_now_ms();
    bytes_sent_ += payload_len;
    
    const struct tcphdr* tcp = reinterpret_cast<const struct tcphdr*>(tcp_header);
    uint32_t ack_num = ntohl(tcp->ack_seq);
    uint32_t seq_num = ntohl(tcp->seq);

    uint32_t raw_window = ntohs(tcp->window);
    peer_window_ = (raw_window << snd_wscale_);

    if (tcp->ack) {
        uint64_t now = get_now_ms();
        
        // Fast Retransmit
        if (ack_num == last_ack_num_) {
            dup_acks_++;
            if (dup_acks_ == 3) {
                if (!unacked_queue_.empty()) {
                    SentSegment& seg = unacked_queue_.front();
                    send_raw_tcp_packet(seg.flags, seg.seq, client_seq_, seg.data.data(), seg.data.size());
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
                if (seg.retries == 0) update_rtt(now - seg.tx_time);
                unacked_queue_.pop_front();
                // rto_ms_ = 200; // Removed aggressive reset
            } else {
                break;
            }
        }
    }

    if (tcp->syn && !tcp->ack) {
        // Parse Options
        const uint8_t* options = (const uint8_t*)(tcp_header + sizeof(struct tcphdr));
        int options_len = (tcp->doff * 4) - sizeof(struct tcphdr);
        for (int i = 0; i < options_len;) {
            uint8_t kind = options[i];
            if (kind == 0) break;
            if (kind == 1) { i++; continue; }
            if (i + 1 >= options_len) break;
            uint8_t len = options[i + 1];
            if (len < 2) { i++; continue; }

            if (kind == 2 && len == 4 && i + 2 < options_len) { // MSS
                uint16_t mss_val = (options[i + 2] << 8) | options[i + 3];
                if (mss_val > 0) peer_mss_ = mss_val;
            }

            if (kind == 3 && len == 3 && i + 2 < options_len) {
                snd_wscale_ = options[i + 2];
                if (snd_wscale_ > 14) snd_wscale_ = 14;
            }
            i += len;
        }
        
        // DoH Check (IPv6)
        if (dst_port_ == 443) {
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

    if (tcp->ack) {
        if (state_ == State::SYN_RECEIVED) {
            state_ = State::ESTABLISHED;
            connect_upstream();
            return true;
        }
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
            send_ack();
        } else if (static_cast<int32_t>(seq_num - client_seq_) > 0) {
            if (out_of_order_buffer_.size() < 100) {
                out_of_order_buffer_[seq_num] = std::vector<uint8_t>(payload, payload + payload_len);
            }
            send_ack();
        } else {
            send_ack();
        }
    }

    return true;
}

    void TcpProxyConnectionV6::process_payload(const uint8_t* payload, size_t payload_len) {
        if (payload_len > 16384) return;

        // Keep alive reference
        auto self = std::static_pointer_cast<TcpProxyConnectionV6>(shared_from_this());

        // Optimistic Forwarding
        write_upstream(payload, payload_len);
        client_seq_ += payload_len;
        
        if (state_ == State::CLOSED) return;
        
        if (fast_path_) return;

        if (!analysis_started_) {
             // Fast fail for non-TLS
             if (payload_len > 0 && payload[0] != 0x16) {
                 fast_path_ = true;
                 return;
             }

             analysis_started_ = true;
             std::vector<uint8_t> packet_copy(payload, payload + payload_len);

             zero::core::EpollLoop::instance()->get_connection_worker_pool()->enqueue_generic([self, packet_copy]() {
                 std::string sni = zero::analysis::DetectionBridge::extract_sni(packet_copy);
                 
                 if (!sni.empty()) {
                     auto action = zero::core::PolicyManager::instance()->check_flow(self->uid_, sni, 0, self->get_dst_port());
                     
                     if (action == zero::core::Action::BLOCK) {
                         // Only post back if blocked
                         zero::core::EpollLoop::instance()->post([self]() {
                             self->reset_connection();
                         });
                     }
                 }
             });
        }
    }


void TcpProxyConnectionV6::close_connection() {
    if (state_ == State::CLOSED) return;

    char dst_ip_str[INET6_ADDRSTRLEN];
    inet_ntop(AF_INET6, &dst_ip_, dst_ip_str, INET6_ADDRSTRLEN);
    zero::jni::log_connection(
        (long)time(nullptr) * 1000, 
        uid_, 
        dst_ip_str, 
        "TCPv6", 
        ntohs(dst_port_), 
        bytes_sent_, 
        bytes_received_, 
        false
    );

    if (upstream_fd_ != -1) {
        zero::core::EpollLoop::instance()->removeFd(upstream_fd_);
        close(upstream_fd_);
        upstream_fd_ = -1;
    }
    state_ = State::CLOSED;
    TcpConnectionManagerV6::instance()->remove_connection(src_ip_, src_port_, dst_ip_, dst_port_);
}

void TcpProxyConnectionV6::reset_connection() {
    send_raw_tcp_packet(TH_RST | TH_ACK, my_seq_, client_seq_, nullptr, 0);
    close_connection();
}

void TcpProxyConnectionV6::on_upstream_data(const std::vector<uint8_t>& data) {
}

void TcpProxyConnectionV6::update_rtt(uint64_t measured_rtt) {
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

void TcpProxyConnectionV6::connect_upstream() {
    auto task = new zero::core::ConnectionSetupTask();
    task->conn_weak = weak_from_this();
    task->epoll_loop_instance = zero::core::EpollLoop::instance();
    task->protocol = IPPROTO_TCP;
    task->is_ipv6 = true;
    task->src_ip_v6 = src_ip_;
    task->dst_ip_v6 = dst_ip_;
    task->src_port = src_port_;
    task->dst_port = dst_port_;

    zero::core::EpollLoop::instance()->get_connection_worker_pool()->enqueue(task);
}

void TcpProxyConnectionV6::write_upstream(const uint8_t* data, size_t len) {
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

void TcpProxyConnectionV6::flush_upstream_buffer() {
    if (upstream_fd_ == -1 || pending_upstream_buffer_.empty()) return;
    
    struct iovec iov[2];
    int iov_count = pending_upstream_buffer_.get_read_vectors(iov);
    if (iov_count == 0) return;

    ssize_t n = writev(upstream_fd_, iov, iov_count);
    if (n > 0) {
        pending_upstream_buffer_.consume(n);
    }
}

void TcpProxyConnectionV6::read_upstream() {
    // Enterprise Optimization: Use thread_local buffer to avoid large stack allocation (64KB)
    static thread_local std::vector<uint8_t> buf_vec(65536);
    uint8_t* buf = buf_vec.data();
    size_t buf_size = buf_vec.size();

    int max_reads = 5;
    while (max_reads-- > 0) {
        ssize_t n = read(upstream_fd_, buf, buf_size);
        if (n > 0) {
            send_data_to_tun(buf, n);
        } else {
            if (n == 0) close_connection();
            else if (errno != EAGAIN && errno != EWOULDBLOCK) close_connection();
            break;
        }
    }
}

void TcpProxyConnectionV6::send_syn_ack() { 
    uint8_t options[] = {
        0x02, 0x04, 0x05, 0x46, // MSS 1350
        0x01,                   // NOP
        0x03, 0x03, 0x05        // Window Scale 5
    };
    send_tcp_packet(TH_SYN | TH_ACK, options, sizeof(options)); 
}
void TcpProxyConnectionV6::send_ack() { send_tcp_packet(TH_ACK, nullptr, 0); }
void TcpProxyConnectionV6::send_data_to_tun(const uint8_t* data, size_t len) {
    bytes_received_ += len;
    const size_t MSS = peer_mss_ > 0 ? peer_mss_ : 1220; // IPv6 Min MSS is 1220 usually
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

void TcpProxyConnectionV6::send_tcp_packet(uint8_t flags, const uint8_t* payload, size_t payload_len) {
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

void TcpProxyConnectionV6::send_raw_tcp_packet(uint8_t flags, uint32_t seq, uint32_t ack, const uint8_t* payload, size_t payload_len) {
    if (!tun_write_cb_) return;

    size_t total_len = sizeof(struct ip6_hdr) + sizeof(struct tcphdr) + payload_len;
    if (total_len > 2048) return;
    uint8_t packet[2048];

    struct ip6_hdr* ip = reinterpret_cast<struct ip6_hdr*>(packet);
    struct tcphdr* tcp = reinterpret_cast<struct tcphdr*>(packet + sizeof(struct ip6_hdr));
    uint8_t* data_ptr = packet + sizeof(struct ip6_hdr) + sizeof(struct tcphdr);

    ip->ip6_flow = htonl(0x60000000);
    ip->ip6_plen = htons(sizeof(struct tcphdr) + payload_len);
    ip->ip6_nxt = IPPROTO_TCP;
    ip->ip6_hlim = 64;
    ip->ip6_src = dst_ip_;
    ip->ip6_dst = src_ip_;

    tcp->source = dst_port_;
    tcp->dest = src_port_;
    tcp->seq = htonl(seq);
    tcp->ack_seq = htonl(ack);
    tcp->doff = 5;
    tcp->fin = (flags & TH_FIN) ? 1 : 0;
    tcp->syn = (flags & TH_SYN) ? 1 : 0;
    tcp->rst = (flags & TH_RST) ? 1 : 0; tcp->psh = (flags & TH_PUSH) ? 1 : 0;
    tcp->ack = (flags & TH_ACK) ? 1 : 0;
    tcp->urg = 0;
    
    size_t buffer_cap = pending_upstream_buffer_.capacity();
    size_t buffer_size = pending_upstream_buffer_.size();
    size_t free_space = buffer_cap - buffer_size;
    if (free_space > 65535U << rcv_wscale_) free_space = 65535U << rcv_wscale_;
    tcp->window = htons((uint16_t)(free_space >> rcv_wscale_));
    
    tcp->check = 0;
    tcp->urg_ptr = 0;

    if (payload && payload_len > 0) memcpy(data_ptr, payload, payload_len);

    PseudoHeaderV6 ph;
    ph.src = ip->ip6_src;
    ph.dst = ip->ip6_dst;
    ph.len = htonl(sizeof(struct tcphdr) + payload_len);
    memset(ph.zero, 0, 3);
    ph.next_header = IPPROTO_TCP;

    // Checksum calculation (needs to be robust, simple sum here)
    // Ideally reuse checksum_v6 logic which handles vector if we want, but here we have contiguous block
    // We can cast the pseudoheader to uint16*? No, strict aliasing.
    // Let's construct a temporary buffer for checksum or update checksum_v6 to take separate parts?
    // The original code constructed a vector `pseudo_packet`. That is ALSO an allocation.
    
    // Optimization: Checksum without allocation
    // We can checksum the ph struct, then checksum the tcp header + payload.
    // But checksum_v6 expects contiguous.
    // Let's keep the vector for checksum ONLY if necessary, OR fix checksum_v6.
    // Actually, let's stick to the original logic but use stack buffer for `pseudo_packet` too if possible.
    // `sizeof(PseudoHeaderV6) + sizeof(struct tcphdr) + payload_len` ~ 40 + 20 + 1400 ~ 1460. Fits in 2048.
    
    uint8_t pseudo_buf[2048];
    size_t ps_len = sizeof(PseudoHeaderV6) + sizeof(struct tcphdr) + payload_len;
    memcpy(pseudo_buf, &ph, sizeof(PseudoHeaderV6));
    memcpy(pseudo_buf + sizeof(PseudoHeaderV6), tcp, sizeof(struct tcphdr) + payload_len);
    tcp->check = checksum_v6(pseudo_buf, ps_len);

    tun_write_cb_(packet, total_len);
}

// Manager V6
static TcpConnectionManagerV6* g_manager_v6 = nullptr;

TcpConnectionManagerV6* TcpConnectionManagerV6::instance() {
    if (!g_manager_v6) g_manager_v6 = new TcpConnectionManagerV6();
    return g_manager_v6;
}

void TcpConnectionManagerV6::set_tun_write_callback(TunWriteCallback cb) { tun_write_cb_ = cb; }

bool TcpConnectionManagerV6::KeyV6::operator<(const KeyV6& other) const {
    int cmp = memcmp(&src, &other.src, sizeof(src));
    if (cmp != 0) return cmp < 0;
    if (src_port != other.src_port) return src_port < other.src_port;
    cmp = memcmp(&dst, &other.dst, sizeof(dst));
    if (cmp != 0) return cmp < 0;
    return dst_port < other.dst_port;
}

TcpConnection* TcpConnectionManagerV6::create_connection(const struct in6_addr& src_ip, uint16_t src_port, const struct in6_addr& dst_ip, uint16_t dst_port) {
    std::lock_guard<std::mutex> lock(mutex_);
    
    if (zero::core::EpollLoop::instance()->get_active_connections() > 500) {
        KeyV6 oldest_key;
        uint64_t oldest_time = -1;
        bool found = false;
        
        if (!connections_.empty()) {
            oldest_key = connections_.begin()->first;
            for (const auto& pair : connections_) {
                uint64_t t = pair.second->last_activity();
                if (t < oldest_time) {
                    oldest_time = t;
                    oldest_key = pair.first;
                    found = true;
                }
            }
        }
        
        if (found) {
            LOGI("Evicting oldest TCPv6 connection.");
            connections_.erase(oldest_key);
        }
    }
    
    KeyV6 key;
    int cmp = memcmp(&src_ip, &dst_ip, sizeof(src_ip));
    if (cmp < 0 || (cmp == 0 && src_port < dst_port)) {
        key = {src_ip, src_port, dst_ip, dst_port};
    } else {
        key = {dst_ip, dst_port, src_ip, src_port};
    }
    
    auto it = connections_.find(key);
    if (it != connections_.end()) return it->second.get();

    auto conn = std::make_shared<TcpProxyConnectionV6>(src_ip, src_port, dst_ip, dst_port);
    conn->set_tun_write_callback(tun_write_cb_);
    connections_[key] = conn;
    return conn.get();
}

TcpConnection* TcpConnectionManagerV6::get_connection(const struct in6_addr& src_ip, uint16_t src_port, const struct in6_addr& dst_ip, uint16_t dst_port) {
    std::lock_guard<std::mutex> lock(mutex_);
    
    KeyV6 key;
    int cmp = memcmp(&src_ip, &dst_ip, sizeof(src_ip));
    if (cmp < 0 || (cmp == 0 && src_port < dst_port)) {
        key = {src_ip, src_port, dst_ip, dst_port};
    } else {
        key = {dst_ip, dst_port, src_ip, src_port};
    }

    auto it = connections_.find(key);
    return (it != connections_.end()) ? it->second.get() : nullptr;
}

void TcpConnectionManagerV6::remove_connection(const struct in6_addr& src_ip, uint16_t src_port, const struct in6_addr& dst_ip, uint16_t dst_port) {
    std::lock_guard<std::mutex> lock(mutex_);
    
    KeyV6 key;
    int cmp = memcmp(&src_ip, &dst_ip, sizeof(src_ip));
    if (cmp < 0 || (cmp == 0 && src_port < dst_port)) {
        key = {src_ip, src_port, dst_ip, dst_port};
    } else {
        key = {dst_ip, dst_port, src_ip, src_port};
    }

    connections_.erase(key);
}

void TcpConnectionManagerV6::cleanup_closed_connections() {
    std::lock_guard<std::mutex> lock(mutex_);
    uint64_t now = get_now_ms();
    uint64_t timeout = 1800000; // 30 Minutes
    
    for (auto it = connections_.begin(); it != connections_.end(); ) {
        it->second->check_timeouts();

        if (it->second->is_closed() || (now - it->second->last_activity() > timeout)) {
             it = connections_.erase(it);
        } else {
            ++it;
        }
    }
}

void TcpConnectionManagerV6::reset_all_connections() {
    std::lock_guard<std::mutex> lock(mutex_);

    LOGI("Resetting all TCPv6 connections. Count: %zu", connections_.size());
    
    for (auto& pair : connections_) {
        pair.second->reset_connection();
    }
    connections_.clear();
}

}
}