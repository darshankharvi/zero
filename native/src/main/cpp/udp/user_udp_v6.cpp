#include "user_udp_v6.h"
#include "../core/epoll_loop.h"
#include "../core/garbage_collector.h"
#include "../jni/vpn_protector.h"
#include "../core/policy_manager.h"
#include <sys/epoll.h>
#include <sys/socket.h>
#include <netinet/ip6.h>
#include <netinet/udp.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <cstring>
#include <android/log.h>
#include <cerrno>
#include <ctime>

#include "../analysis/detection_bridge.h"

#define LOG_TAG "ZeroUserUdpV6"
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)

namespace zero {
namespace udp {

constexpr int MAX_PACKETS_TO_INSPECT = 5;

extern uint64_t get_now_ms(); // Helper from user_udp.cpp or user_tcp.cpp if available, or redefine

static uint64_t get_now_ms_local() {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

UdpProxyConnectionV6::UdpProxyConnectionV6(const struct in6_addr& src_ip, uint16_t src_port, const struct in6_addr& dst_ip, uint16_t dst_port)
    : src_ip_(src_ip), src_port_(src_port), dst_ip_(dst_ip), dst_port_(dst_port), state_(State::PENDING_SETUP) {
    
    last_activity_ = get_now_ms_local();
    bytes_sent_ = 0;
    bytes_received_ = 0;
    uid_ = -1; // Initialize uid_
    
    zero::core::EpollLoop::instance()->increment_connections();
}

void UdpProxyConnectionV6::start_setup() {
    auto task = new zero::core::ConnectionSetupTask();
    task->conn_weak = weak_from_this();
    task->epoll_loop_instance = zero::core::EpollLoop::instance();
    task->protocol = IPPROTO_UDP;
    task->is_ipv6 = true;
    task->src_ip_v6 = src_ip_;
    task->dst_ip_v6 = dst_ip_;
    task->src_port = src_port_;
    task->dst_port = dst_port_;

    zero::core::EpollLoop::instance()->get_connection_worker_pool()->enqueue(task);
}

UdpProxyConnectionV6::~UdpProxyConnectionV6() {
    zero::core::EpollLoop::instance()->decrement_connections();
    close_connection();
}

// NativeVpnConnection implementations
void UdpProxyConnectionV6::complete_setup(zero::core::ConnectionSetupResult result, int upstream_fd, int resolved_uid) {
    if (result == zero::core::ConnectionSetupResult::SUCCESS) {
        this->uid_ = resolved_uid;
        this->upstream_fd_ = upstream_fd;
        this->state_ = State::ESTABLISHED;

        zero::core::EpollLoop::instance()->addFd(upstream_fd_, EPOLLIN | EPOLLET, [this](uint32_t events) {
            last_activity_ = get_now_ms_local();
            if (events & EPOLLIN) read_upstream();
        });
    } else {
        if (result == zero::core::ConnectionSetupResult::POLICY_BLOCKED) {
            char dst_ip_str[INET6_ADDRSTRLEN];
            inet_ntop(AF_INET6, &dst_ip_, dst_ip_str, INET6_ADDRSTRLEN);
            zero::jni::log_connection((long)time(nullptr) * 1000, resolved_uid, dst_ip_str, "UDPv6", ntohs(dst_port_), 0, 0, true);
        }
        close_connection();
    }
}

int UdpProxyConnectionV6::get_protocol() const { return IPPROTO_UDP; }
uint32_t UdpProxyConnectionV6::get_src_ip_v4() const { return 0; } // Not applicable for IPv6
uint32_t UdpProxyConnectionV6::get_dst_ip_v4() const { return 0; } // Not applicable for IPv6
void UdpProxyConnectionV6::get_src_ip_v6(in6_addr& out) const { out = src_ip_; }
void UdpProxyConnectionV6::get_dst_ip_v6(in6_addr& out) const { out = dst_ip_; }
uint16_t UdpProxyConnectionV6::get_src_port() const { return src_port_; }
uint16_t UdpProxyConnectionV6::get_dst_port() const { return dst_port_; }

void UdpProxyConnectionV6::on_tun_packet(const uint8_t* payload, size_t len) {
    last_activity_ = get_now_ms_local();
    bytes_sent_ += len;
    send(upstream_fd_, payload, len, 0);

    // OPTIMIZATION: Check Once
    if (!analysis_started_) {
        analysis_started_ = true;
        
        auto self = std::static_pointer_cast<UdpProxyConnectionV6>(shared_from_this());
        std::vector<uint8_t> packet_copy(payload, payload + len);

        zero::core::EpollLoop::instance()->get_connection_worker_pool()->enqueue_generic([self, packet_copy]() {
            // Worker Thread: QUIC / HTTP3 Inspection
            std::string quic_sni = zero::analysis::DetectionBridge::extract_quic_sni(packet_copy);
            if (!quic_sni.empty()) {
                auto action = zero::core::PolicyManager::instance()->check_flow(self->uid_, quic_sni, 0, self->get_dst_port());
                if (action == zero::core::Action::BLOCK) {
                    zero::core::EpollLoop::instance()->post([self, quic_sni]() {
                        LOGE("Blocking QUIC flow to %s", quic_sni.c_str());
                        self->close_connection();
                    });
                    return;
                }
            }
            
            // Worker Thread: Deep Packet Inspection (DNS)
            if (self->get_dst_port() == htons(53) && packet_copy.size() > 12) { // UDP Port 53 = DNS
                uint16_t q_count = (packet_copy[4] << 8) | packet_copy[5];
                
                if (q_count == 1) {
                    // Parse Query Section to extract QNAME
                    size_t offset = 12;
                    std::string domain_name;
                    size_t len = packet_copy.size();
                    const uint8_t* payload_ptr = packet_copy.data();
                    
                    while (offset < len) {
                        uint8_t len_label = payload_ptr[offset++];
                        if (len_label == 0) break;
                        if ((len_label & 0xC0) == 0xC0) { offset++; break; }
                        
                        if (!domain_name.empty()) domain_name += ".";
                        if (offset + len_label > len) break;
                        
                        domain_name.append((char*)&payload_ptr[offset], len_label);
                        offset += len_label;
                    }
                    
                    if (!domain_name.empty()) {
                        auto action = zero::core::PolicyManager::instance()->check_flow(self->uid_, domain_name, 0, self->get_dst_port());
                        if (action == zero::core::Action::BLOCK) {
                            // DNS Response Generation needs to happen on Main Thread or be carefully managed
                            // Since send_back_to_tun is not thread safe, we pass the decision back.
                            zero::core::EpollLoop::instance()->post([self, domain_name, packet_copy]() {
                                LOGE("Blocking DNS query for: %s", domain_name.c_str());
                                
                                std::vector<uint8_t> dns_resp = packet_copy;
                                if (dns_resp.size() >= 4) {
                                    dns_resp[2] |= 0x80; // QR bit
                                    dns_resp[3] |= 0x80; // RA bit
                                    dns_resp[3] = (dns_resp[3] & 0xF0) | 0x03; // RCODE=3
                                    
                                    self->send_back_to_tun(dns_resp.data(), dns_resp.size());
                                }
                                char dst_ip_str[INET6_ADDRSTRLEN];
                                in6_addr dst_ip;
                                self->get_dst_ip_v6(dst_ip);
                                inet_ntop(AF_INET6, &dst_ip, dst_ip_str, INET6_ADDRSTRLEN);
                                zero::jni::log_connection((long)time(nullptr) * 1000, self->uid_, dst_ip_str, "DNS", 53, self->bytes_sent_, self->bytes_received_, true);
                            });
                            return;
                        }
                    }
                }
            }
        });
    }

    send(upstream_fd_, payload, len, 0);
}

void UdpProxyConnectionV6::close_connection() {
    if (upstream_fd_ != -1) {
        char dst_ip_str[INET6_ADDRSTRLEN];
        inet_ntop(AF_INET6, &dst_ip_, dst_ip_str, INET6_ADDRSTRLEN);
        
        zero::jni::log_connection(
            (long)time(nullptr) * 1000, 
            uid_, 
            dst_ip_str, 
            "UDPv6", 
            ntohs(dst_port_), 
            bytes_sent_, 
            bytes_received_, 
            false
        );
    }

    if (upstream_fd_ != -1) {
        zero::core::EpollLoop::instance()->removeFd(upstream_fd_);
        close(upstream_fd_);
        upstream_fd_ = -1;
    }
    state_ = State::CLOSED;
    UdpConnectionManagerV6::instance()->remove_connection(src_ip_, src_port_, dst_ip_, dst_port_);
}

void UdpProxyConnectionV6::read_upstream() {
    uint8_t buf[4096];
    int max_reads = 10;
    while (max_reads-- > 0) {
        ssize_t n = recv(upstream_fd_, buf, sizeof(buf), 0);
        if (n > 0) send_back_to_tun(buf, n);
        else break;
    }
}

void UdpProxyConnectionV6::send_back_to_tun(const uint8_t* data, size_t len) {
    bytes_received_ += len;
    if (!tun_write_cb_) return;

    size_t total_len = sizeof(struct ip6_hdr) + sizeof(struct udphdr) + len;
    if (total_len > 2048) return;
    uint8_t packet[2048];

    struct ip6_hdr* ip = reinterpret_cast<struct ip6_hdr*>(packet);
    struct udphdr* udp = reinterpret_cast<struct udphdr*>(packet + sizeof(struct ip6_hdr));
    uint8_t* data_ptr = packet + sizeof(struct ip6_hdr) + sizeof(struct udphdr);

    ip->ip6_flow = htonl(0x60000000);
    ip->ip6_plen = htons(sizeof(struct udphdr) + len);
    ip->ip6_nxt = IPPROTO_UDP;
    ip->ip6_hlim = 64;
    ip->ip6_src = dst_ip_;
    ip->ip6_dst = src_ip_;

    udp->source = dst_port_;
    udp->dest = src_port_;
    udp->len = htons(sizeof(struct udphdr) + len);
    udp->check = 0; 

    memcpy(data_ptr, data, len);
    tun_write_cb_(packet, total_len);
}

static UdpConnectionManagerV6* g_instance_v6 = nullptr;

UdpConnectionManagerV6* UdpConnectionManagerV6::instance() {
    if (!g_instance_v6) g_instance_v6 = new UdpConnectionManagerV6();
    return g_instance_v6;
}

void UdpConnectionManagerV6::set_tun_write_callback(TunWriteCallback cb) { tun_write_cb_ = cb; }

UdpConnection* UdpConnectionManagerV6::get_or_create_connection(const struct in6_addr& src_ip, uint16_t src_port, const struct in6_addr& dst_ip, uint16_t dst_port) {
    std::lock_guard<std::mutex> lock(mutex_);
    
    // Normalize key for symmetry
    KeyV6 key;
    int cmp = memcmp(&src_ip, &dst_ip, sizeof(src_ip));
    if (cmp < 0 || (cmp == 0 && src_port < dst_port)) {
        key = {src_ip, src_port, dst_ip, dst_port};
    } else {
        key = {dst_ip, dst_port, src_ip, src_port};
    }
    
    auto it = connections_.find(key);
    if (it != connections_.end()) return it->second.get();

    if (zero::core::EpollLoop::instance()->get_active_connections() > 500) {
        KeyV6 oldest_key;
        bool found = false;
        uint64_t oldest_time = -1;
        
        if (!connections_.empty()) {
             oldest_key = connections_.begin()->first;
             for (const auto& pair : connections_) {
                 if (pair.second->last_activity() < oldest_time) {
                     oldest_time = pair.second->last_activity();
                     oldest_key = pair.first;
                     found = true;
                 }
             }
        }
        
        if (found) {
             LOGI("Evicting oldest UDPv6 connection.");
             auto vit = connections_.find(oldest_key);
             if (vit != connections_.end()) {
                 vit->second->close_connection();
                 connections_.erase(vit);
             }
        }
    }

    auto conn = std::make_shared<UdpProxyConnectionV6>(src_ip, src_port, dst_ip, dst_port);
    conn->start_setup();
    conn->set_tun_write_callback(tun_write_cb_);
    connections_[key] = conn;
    return conn.get();
}

void UdpConnectionManagerV6::remove_connection(const struct in6_addr& src_ip, uint16_t src_port, const struct in6_addr& dst_ip, uint16_t dst_port) {
    std::lock_guard<std::mutex> lock(mutex_);
    
    // Normalize key for symmetry
    KeyV6 key;
    int cmp = memcmp(&src_ip, &dst_ip, sizeof(src_ip));
    if (cmp < 0 || (cmp == 0 && src_port < dst_port)) {
        key = {src_ip, src_port, dst_ip, dst_port};
    } else {
        key = {dst_ip, dst_port, src_ip, src_port};
    }

    connections_.erase(key);
}

void UdpConnectionManagerV6::cleanup_stale_connections(uint64_t timeout_ms) {
    std::lock_guard<std::mutex> lock(mutex_);
    uint64_t now = get_now_ms_local(); 
    
    for (auto it = connections_.begin(); it != connections_.end(); ) {
        uint64_t effective_timeout = it->second->is_dns() ? 5000 : 300000; // 5 Minutes
        if (now - it->second->last_activity() > effective_timeout) {
            it->second->close_connection();
            it = connections_.erase(it);
        } else {
            ++it;
        }
    }
}

void UdpConnectionManagerV6::reset_all_connections() {
    std::lock_guard<std::mutex> lock(mutex_);
    LOGI("Resetting all UDPv6 connections. Count: %zu", connections_.size());
    for (auto& pair : connections_) {
        pair.second->close_connection();
    }
    connections_.clear();
}

}
}