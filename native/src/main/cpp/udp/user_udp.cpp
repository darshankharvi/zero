#include "user_udp.h"
#include "../core/epoll_loop.h"
#include "../core/garbage_collector.h"
#include "../jni/vpn_protector.h"
#include "../core/policy_manager.h"
#include <sys/epoll.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/udp.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <cstring>
#include <android/log.h>
#include <map>
#include <mutex>
#include <cerrno>
#include <ctime>
#include <vector>
#include "../analysis/detection_bridge.h"

#define LOG_TAG "ZeroUserUdp"
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)

namespace zero {
namespace udp {

// Helper for current time in ms
uint64_t get_now_ms() {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

// Helper to sum 16-bit words (Copied from user_tcp.cpp)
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

class UdpProxyConnection : public UdpConnection {
public:
    UdpProxyConnection(uint32_t src_ip, uint16_t src_port, uint32_t dst_ip, uint16_t dst_port) 
        : src_ip_(src_ip), src_port_(src_port), dst_ip_(dst_ip), dst_port_(dst_port), state_(State::PENDING_SETUP) {
        
        zero::core::EpollLoop::instance()->increment_connections();

        auto task = new zero::core::ConnectionSetupTask();
        task->conn_ptr = this;
        task->epoll_loop_instance = zero::core::EpollLoop::instance();
        task->protocol = IPPROTO_UDP;
        task->is_ipv6 = false;
        task->src_ip_v4 = src_ip_;
        task->dst_ip_v4 = dst_ip_;
        task->src_port = src_port_;
        task->dst_port = dst_port_;

        zero::core::EpollLoop::instance()->get_connection_worker_pool()->enqueue(task);
    }

    ~UdpProxyConnection() {
        zero::core::EpollLoop::instance()->decrement_connections();
        close_connection();
    }

    // NativeVpnConnection implementations
    void complete_setup(zero::core::ConnectionSetupResult result, int upstream_fd, int resolved_uid) override {
        if (result == zero::core::ConnectionSetupResult::SUCCESS) {
            this->uid_ = resolved_uid;
            this->upstream_fd_ = upstream_fd;
            this->state_ = State::ESTABLISHED;

            zero::core::EpollLoop::instance()->addFd(upstream_fd_, EPOLLIN | EPOLLET, [this](uint32_t events) {
                last_activity_ = get_now_ms();
                if (events & EPOLLIN) {
                    read_upstream();
                }
            });
        } else {
            if (result == zero::core::ConnectionSetupResult::POLICY_BLOCKED) {
                char dst_ip_str[INET_ADDRSTRLEN];
                inet_ntop(AF_INET, &dst_ip_, dst_ip_str, INET_ADDRSTRLEN);
                zero::jni::log_connection((long)time(nullptr) * 1000, resolved_uid, dst_ip_str, (dst_port_ == htons(53)) ? "DNS" : "UDP", ntohs(dst_port_), 0, 0, true);
            }
            close_connection();
        }
    }

    int get_protocol() const override { return IPPROTO_UDP; }
    uint32_t get_src_ip_v4() const override { return src_ip_; }
    uint32_t get_dst_ip_v4() const override { return dst_ip_; }
    void get_src_ip_v6(in6_addr& out) const override { (void)out; } // Not applicable for IPv4
    void get_dst_ip_v6(in6_addr& out) const override { (void)out; } // Not applicable for IPv4
    uint16_t get_src_port() const override { return src_port_; }
    uint16_t get_dst_port() const override { return dst_port_; }

    ~UdpProxyConnection() {
        zero::core::EpollLoop::instance()->decrement_connections();
        close_connection();
    }

    void on_tun_packet(const uint8_t* payload, size_t len) override {
        last_activity_ = get_now_ms();
        bytes_sent_ += len;
        
        bool is_dns_packet = (dst_port_ == htons(53));
        LOGI("UDP Packet [IPv4]: SrcPort=%d DstPort=%d Len=%zu FD=%d IsDNS=%d", 
             ntohs(src_port_), ntohs(dst_port_), len, upstream_fd_, is_dns_packet);
        
        if (upstream_fd_ == -1) {
             LOGE("UDP Packet dropped: Upstream FD is invalid (-1)");
             return;
        }

        // OPTIMIZATION: Only inspect the first few packets (Handshake/DNS)
        if (packets_processed_ < 5) {
            // QUIC / HTTP3 Inspection
            std::vector<uint8_t> data_vec(payload, payload + len); 
            std::string quic_sni = zero::analysis::DetectionBridge::extract_quic_sni(data_vec);
            if (!quic_sni.empty()) {
                 LOGI("QUIC Hello: %s", quic_sni.c_str());
                 auto action = zero::core::PolicyManager::instance()->check_flow(uid_, quic_sni, dst_ip_, dst_port_);
                 if (action == zero::core::Action::BLOCK) {
                      LOGE("Blocking QUIC flow to %s", quic_sni.c_str());
                      return;
                 }
            }
            
            // Deep Packet Inspection (DNS)
            if (dst_port_ == 53 && len > 12) { // UDP Port 53 = DNS
                // Parse DNS Header
                // ID (2), Flags (2), QDCOUNT (2), ANCOUNT (2), NSCOUNT (2), ARCOUNT (2)
                uint16_t q_count = (payload[4] << 8) | payload[5];
                
                if (q_count == 1) {
                    // Parse Query Section to extract QNAME
                    int offset = 12;
                    std::string domain_name;
                    
                    // Simple label parser (3www6google3com0)
                    while (offset < len) {
                        uint8_t len_label = payload[offset++];
                        if (len_label == 0) break;
                        if ((len_label & 0xC0) == 0xC0) { offset++; break; } // Compression pointer
                        
                        if (!domain_name.empty()) domain_name += ".";
                        if (offset + len_label > len) break;
                        
                        domain_name.append((char*)&payload[offset], len_label);
                        offset += len_label;
                    }
                    
                    if (!domain_name.empty()) {
                        LOGI("DNS Query: %s", domain_name.c_str());
                        auto action = zero::core::PolicyManager::instance()->check_flow(uid_, domain_name, dst_ip_, dst_port_);
                        if (action == zero::core::Action::BLOCK) {
                            LOGE("Blocking DNS query for: %s", domain_name.c_str());
                            
                            // Spoof NXDOMAIN Response
                            std::vector<uint8_t> dns_resp(payload, payload + len);
                            if (len >= 4) {
                                // Set QR=1 (Response), RA=1 (Recursion Available), RCODE=3 (NXDOMAIN)
                                dns_resp[2] |= 0x80; // QR bit
                                dns_resp[3] |= 0x80; // RA bit
                                dns_resp[3] = (dns_resp[3] & 0xF0) | 0x03; // RCODE bits
                                
                                send_back_to_tun(dns_resp.data(), dns_resp.size());
                            }
                            // Log blocked DNS
                            char dst_ip_str[INET_ADDRSTRLEN];
                            inet_ntop(AF_INET, &dst_ip_, dst_ip_str, INET_ADDRSTRLEN);
                            zero::jni::log_connection((long)time(nullptr) * 1000, uid_, dst_ip_str, "DNS", 53, bytes_sent_, bytes_received_, true);
                            return;
                        }
                    }
                }
            }
        }
        
        packets_processed_++;
        send(upstream_fd_, payload, len, 0);
    }

    void close_connection() override {
        if (upstream_fd_ != -1 || packets_processed_ > 0) {
             char dst_ip_str[INET_ADDRSTRLEN];
             inet_ntop(AF_INET, &dst_ip_, dst_ip_str, INET_ADDRSTRLEN);
             zero::jni::log_connection(
                (long)time(nullptr) * 1000, 
                uid_, 
                dst_ip_str, 
                (dst_port_ == htons(53)) ? "DNS" : "UDP", 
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
    }

    uint64_t last_activity() const override { return last_activity_; }
    bool is_dns() const override { return dst_port_ == htons(53); }
    bool is_closed() const override { return state_ == State::CLOSED; }

private:
    void read_upstream() {
        uint8_t buf[4096];
        int max_reads = 10; // Limit reads to prevent starvation
        while (max_reads-- > 0) {
            ssize_t n = recv(upstream_fd_, buf, sizeof(buf), 0);
            if (n > 0) {
                send_back_to_tun(buf, n);
            } else {
                break;
            }
        }
    }

    void send_back_to_tun(const uint8_t* data, size_t len) {
        bytes_received_ += len;
        if (!tun_write_cb_) return;

        size_t total_len = sizeof(struct iphdr) + sizeof(struct udphdr) + len;
        if (total_len > 2048) return;
        uint8_t packet[2048];

        struct iphdr* ip = reinterpret_cast<struct iphdr*>(packet);
        struct udphdr* udp = reinterpret_cast<struct udphdr*>(packet + sizeof(struct iphdr));
        uint8_t* data_ptr = packet + sizeof(struct iphdr) + sizeof(struct udphdr);

        ip->ihl = 5;
        ip->version = 4;
        ip->tos = 0;
        ip->tot_len = htons(total_len);
        ip->id = 0;
        ip->frag_off = 0;
        ip->ttl = 64;
        ip->protocol = IPPROTO_UDP;
        ip->check = 0;
        ip->check = checksum(ip, sizeof(struct iphdr)); // Calculate Checksum
        ip->saddr = dst_ip_;
        ip->daddr = src_ip_;
        
        udp->source = dst_port_;
        udp->dest = src_port_;
        udp->len = htons(sizeof(struct udphdr) + len);
        udp->check = 0; 

        memcpy(data_ptr, data, len);

        tun_write_cb_(packet, total_len);
    }

    int upstream_fd_ = -1;
    uint32_t src_ip_, dst_ip_;
    uint16_t src_port_, dst_port_;
    
    enum class State { CLOSED, PENDING_SETUP, ESTABLISHED };
    State state_;

    uint64_t last_activity_;
    int uid_ = 0;
    int packets_processed_;
    uint64_t bytes_sent_;
    uint64_t bytes_received_;
};

static UdpConnectionManager* g_instance = nullptr;

UdpConnectionManager* UdpConnectionManager::instance() {
    if (!g_instance) g_instance = new UdpConnectionManager();
    return g_instance;
}

void UdpConnectionManager::set_tun_write_callback(TunWriteCallback cb) {
    tun_write_cb_ = cb;
}

UdpConnectionManager::UdpKey UdpConnectionManager::make_key(uint32_t src_ip, uint16_t src_port, uint32_t dst_ip, uint16_t dst_port) {
    if (src_ip < dst_ip || (src_ip == dst_ip && src_port < dst_port)) {
        return {src_ip, dst_ip, src_port, dst_port};
    } else {
        return {dst_ip, src_ip, dst_port, src_port};
    }
}

UdpConnection* UdpConnectionManager::get_or_create_connection(uint32_t src_ip, uint16_t src_port, uint32_t dst_ip, uint16_t dst_port) {
    std::lock_guard<std::mutex> lock(mutex_);
    UdpKey key = make_key(src_ip, src_port, dst_ip, dst_port);
    
    auto it = connections_.find(key);
    if (it != connections_.end()) return it->second;

    if (zero::core::EpollLoop::instance()->get_active_connections() > 500) {
        UdpKey oldest_key;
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
             LOGI("Evicting oldest UDP connection.");
             auto vit = connections_.find(oldest_key);
             if (vit != connections_.end()) {
                 UdpConnection* vic = vit->second;
                 connections_.erase(vit);
                 zero::core::GarbageCollector::instance()->schedule_delete([vic]() { delete vic; });
             }
        }
    }

    auto conn = new UdpProxyConnection(src_ip, src_port, dst_ip, dst_port);
    conn->set_tun_write_callback(tun_write_cb_);
    connections_[key] = conn;
    return conn;
}

void UdpConnectionManager::remove_connection(uint32_t src_ip, uint16_t src_port, uint32_t dst_ip, uint16_t dst_port) {
    std::lock_guard<std::mutex> lock(mutex_);
    UdpKey key = make_key(src_ip, src_port, dst_ip, dst_port);
    auto it = connections_.find(key);
    if (it != connections_.end()) {
        UdpConnection* conn = it->second;
        connections_.erase(it);
        
        zero::core::GarbageCollector::instance()->schedule_delete([conn]() {
            delete conn;
        });
    }
}

void UdpConnectionManager::cleanup_stale_connections(uint64_t timeout_ms) {
    std::lock_guard<std::mutex> lock(mutex_);
    uint64_t now = get_now_ms();
    
    for (auto it = connections_.begin(); it != connections_.end(); ) {
        // Aggressive cleanup for DNS, Extended for others
        uint64_t effective_timeout = it->second->is_dns() ? 10000 : 300000; // 5 Minutes for UDP
        
        if (now - it->second->last_activity() > effective_timeout) {
            UdpConnection* conn = it->second;
            it = connections_.erase(it);
            zero::core::GarbageCollector::instance()->schedule_delete([conn]() {
                delete conn;
            });
        } else {
            ++it;
        }
    }
}

void UdpConnectionManager::reset_all_connections() {
    std::lock_guard<std::mutex> lock(mutex_);
    LOGI("Resetting all UDP connections. Count: %zu", connections_.size());
    for (auto& pair : connections_) {
        UdpConnection* conn = pair.second;
        conn->close_connection(); // UDP doesn't need RST, just close FD
        zero::core::GarbageCollector::instance()->schedule_delete([conn]() {
            delete conn;
        });
    }
    connections_.clear();
}

}
}
