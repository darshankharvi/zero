#include "socket_bridge.h"
#include "epoll_loop.h"
#include "nat_table.h"
#include "policy_manager.h"
#include "../tcp/user_tcp.h"
#include "../udp/user_udp.h"
#include "../tcp/user_tcp_v6.h"
#include "../udp/user_udp_v6.h"

#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/ip_icmp.h>
#include <netinet/icmp6.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <arpa/inet.h>
#include <android/log.h>
#include <cstring>
#include <unistd.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/epoll.h>
#include <errno.h>
#include "vpn_protector.h"

#define LOG_TAG "ZeroSocketBridge"
// Force disable verbose logs for performance even in Debug
#define LOGI(...) 
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

namespace zero {
namespace core {

static uint64_t get_now_ms() {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

uint16_t checksum(const void* data, size_t len) {
    const uint16_t* ptr = static_cast<const uint16_t*>(data);
    uint32_t sum = 0;
    while (len > 1) {
        sum += *ptr++;
        len -= 2;
    }
    if (len > 0) {
        sum += *static_cast<const uint8_t*>(reinterpret_cast<const void*>(ptr));
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    return ~static_cast<uint16_t>(sum);
}

uint16_t pseudo_checksum(uint32_t src, uint32_t dst, uint8_t proto, uint16_t len, const void* payload) {
    uint32_t sum = 0;
    sum += (src >> 16) + (src & 0xFFFF);
    sum += (dst >> 16) + (dst & 0xFFFF);
    sum += htons(proto);
    sum += htons(len);
    
    const uint16_t* p = static_cast<const uint16_t*>(payload);
    size_t n = len;
    while (n > 1) {
        sum += *p++;
        n -= 2;
    }
    if (n > 0) {
        sum += htons(*reinterpret_cast<const uint8_t*>(p) << 8);
    }
    
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return ~static_cast<uint16_t>(sum);
}

void process_ipv4_icmp(const uint8_t* packet, size_t len, struct iphdr* ip) {
    size_t ip_len = ip->ihl * 4;
    if (len < ip_len + sizeof(struct icmphdr)) return;

    struct icmphdr* icmp = reinterpret_cast<struct icmphdr*>(const_cast<uint8_t*>(packet) + ip_len);
    
    if (icmp->type == ICMP_ECHO) {
        uint32_t tmp = ip->saddr; ip->saddr = ip->daddr; ip->daddr = tmp;
        icmp->type = ICMP_ECHOREPLY;
        icmp->checksum = 0;
        size_t icmp_len = len - ip_len;
        icmp->checksum = checksum(icmp, icmp_len);
        EpollLoop::instance()->send_to_tun(packet, len);
    }
}

void process_ipv6_icmp(const uint8_t* packet, size_t len, struct ip6_hdr* ip6) {
    if (len < sizeof(struct ip6_hdr) + sizeof(struct icmp6_hdr)) return;

    struct icmp6_hdr* icmp6 = reinterpret_cast<struct icmp6_hdr*>(const_cast<uint8_t*>(packet) + sizeof(struct ip6_hdr));
    
    if (icmp6->icmp6_type == ICMP6_ECHO_REQUEST) {
        struct in6_addr tmp = ip6->ip6_src; ip6->ip6_src = ip6->ip6_dst; ip6->ip6_dst = tmp;
        icmp6->icmp6_type = ICMP6_ECHO_REPLY;
        icmp6->icmp6_cksum = 0;
        
        struct {
            struct in6_addr src; struct in6_addr dst; uint32_t length; uint8_t zeros[3]; uint8_t next_header;
        } pseudo;
        pseudo.src = ip6->ip6_src; pseudo.dst = ip6->ip6_dst;
        pseudo.length = htonl(len - sizeof(struct ip6_hdr));
        memset(pseudo.zeros, 0, 3); pseudo.next_header = IPPROTO_ICMPV6;
        
        uint32_t sum = 0;
        const uint16_t* p = reinterpret_cast<const uint16_t*>(&pseudo);
        for (size_t i = 0; i < sizeof(pseudo) / 2; ++i) sum += p[i];
        
        const uint16_t* payload = reinterpret_cast<const uint16_t*>(icmp6);
        size_t payload_len = len - sizeof(struct ip6_hdr);
        while (payload_len > 1) { sum += *payload++; payload_len -= 2; }
        if (payload_len > 0) sum += *reinterpret_cast<const uint8_t*>(payload) << 8;
        
        while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
        icmp6->icmp6_cksum = ~static_cast<uint16_t>(sum);
        
        EpollLoop::instance()->send_to_tun(packet, len);
    }
}

void process_ipv4_tcp_passthrough(const uint8_t* packet, size_t len, struct iphdr* ip, struct tcphdr* tcp) {
    size_t ip_len = ip->ihl * 4;
    size_t tcp_len = tcp->doff * 4;
    size_t payload_len = len - ip_len - tcp_len;

    ConnectionKey key{
        static_cast<uint32_t>(ip->saddr),
        static_cast<uint16_t>(tcp->source),
        static_cast<uint32_t>(ip->daddr),
        static_cast<uint16_t>(tcp->dest),
        static_cast<uint8_t>(IPPROTO_TCP)
    };
    ConnectionEntry* entry = NatTable::instance()->get(key);

    if (!entry) {
        if (tcp->syn && !tcp->ack) {
            int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
            if (fd < 0) return;
            
            if (!::zero::jni::protect_socket(fd)) { close(fd); return; }
            
            struct sockaddr_in addr;
            addr.sin_family = AF_INET; addr.sin_addr.s_addr = ip->daddr; addr.sin_port = tcp->dest;
            
            int res = connect(fd, (struct sockaddr*)&addr, sizeof(addr));
            if (res < 0 && errno != EINPROGRESS) { close(fd); return; }
            
            ConnectionEntry new_entry;
            new_entry.upstream_fd = fd;
            new_entry.is_passthrough = true;
            new_entry.last_activity_ms = 0; 
            
            NatTable::instance()->put(key, new_entry);
            
            EpollLoop::instance()->addFd(fd, EPOLLIN, [fd](uint32_t events) {
                extern void handle_upstream_data(int fd, uint32_t events);
                handle_upstream_data(fd, events);
            });
        }
        return;
    }
    
    if (payload_len > 0) {
        write(entry->upstream_fd, packet + ip_len + tcp_len, payload_len);
    }
}

void handle_upstream_data(int fd, uint32_t events) {
    if (events & EPOLLIN) {
        ConnectionKey* key = NatTable::instance()->get_key_by_fd(fd);
        if (!key) return;

        PacketBuffer* buf = BufferPool::instance()->acquire();
        ssize_t n = read(fd, buf->data + 40, BUFFER_SIZE - 40);
        
        if (n > 0) {
            // ... (keep existing logic) ...
            struct iphdr* ip = reinterpret_cast<struct iphdr*>(buf->data);
            ip->version = 4; ip->ihl = 5; ip->tos = 0;
            ip->tot_len = htons(sizeof(struct iphdr) + (key->protocol == IPPROTO_TCP ? sizeof(struct tcphdr) : sizeof(struct udphdr)) + n);
            ip->id = 0; ip->frag_off = 0; ip->ttl = 64; ip->protocol = key->protocol;
            ip->saddr = key->dst_ip; ip->daddr = key->src_ip;
            ip->check = 0; ip->check = checksum(ip, sizeof(struct iphdr));
            
            size_t ip_len = sizeof(struct iphdr);
            
            if (key->protocol == IPPROTO_TCP) {
                 // Only for raw NAT which is hard with stream sockets.
                 // For UDP, this works fine.
            } else if (key->protocol == IPPROTO_UDP) {
                struct udphdr* udp = reinterpret_cast<struct udphdr*>(buf->data + ip_len);
                udp->source = key->dst_port; udp->dest = key->src_port;
                udp->len = htons(sizeof(struct udphdr) + n);
                udp->check = 0;
                udp->check = pseudo_checksum(ip->saddr, ip->daddr, IPPROTO_UDP, sizeof(struct udphdr) + n, udp);
                EpollLoop::instance()->send_to_tun(buf->data, ip_len + sizeof(struct udphdr) + n);
            }
        } else {
             if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK)) {
                EpollLoop::instance()->removeFd(fd); // Cleanup Epoll handler
                NatTable::instance()->remove(*key);
            }
        }
        BufferPool::instance()->release(buf);
    }
}

void process_ipv4_tcp(const uint8_t* packet, size_t len, struct iphdr* ip) {
    if (ip->ihl < 5) return; // Validate IP Header Length
    size_t ip_len = ip->ihl * 4;
    if (len < ip_len + sizeof(struct tcphdr)) return;
    
    struct tcphdr* tcp = reinterpret_cast<struct tcphdr*>(const_cast<uint8_t*>(packet) + ip_len);
    if (tcp->doff < 5) return; // Validate TCP Header Length
    size_t tcp_len = tcp->doff * 4;
    
    if (len < ip_len + tcp_len) return;
    const uint8_t* payload = packet + ip_len + tcp_len;
    size_t payload_len = len - ip_len - tcp_len;

    // Check NatTable first (Fast Path / Passthrough)
    ConnectionKey key{
        static_cast<uint32_t>(ip->saddr),
        static_cast<uint16_t>(tcp->source),
        static_cast<uint32_t>(ip->daddr),
        static_cast<uint16_t>(tcp->dest),
        static_cast<uint8_t>(IPPROTO_TCP)
    };
    if (NatTable::instance()->get(key)) {
        process_ipv4_tcp_passthrough(packet, len, ip, tcp);
        return;
    }

    if (tcp->syn && !tcp->ack) {
        auto action = PolicyManager::instance()->check_flow(0, "", ip->daddr, tcp->dest);
        if (action == Action::BLOCK) return; 
        
        auto conn = zero::tcp::TcpConnectionManager::instance()->create_connection(
            ip->saddr, tcp->source, ip->daddr, tcp->dest
        );
        if (conn) {
            conn->on_tun_packet(packet, ip_len, (const uint8_t*)tcp, tcp_len, payload, payload_len);
        }
    } else {
        auto conn = zero::tcp::TcpConnectionManager::instance()->get_connection(
            ip->saddr, tcp->source, ip->daddr, tcp->dest
        );
        if (conn) {
             conn->on_tun_packet(packet, ip_len, (const uint8_t*)tcp, tcp_len, payload, payload_len);
        }
    }
}

void process_packet(const uint8_t* const_packet, size_t len) {
    if (len < 20) return;
    uint8_t* packet = const_cast<uint8_t*>(const_packet);
    uint8_t version = (packet[0] >> 4);
    
    if (version == 4) {
        struct iphdr* ip = reinterpret_cast<struct iphdr*>(packet);
        if (ip->protocol == IPPROTO_ICMP) {
            process_ipv4_icmp(packet, len, ip);
        } else if (ip->protocol == IPPROTO_TCP) {
            process_ipv4_tcp(packet, len, ip);
        } else if (ip->protocol == IPPROTO_UDP) {
             size_t ip_len = ip->ihl * 4;
             if (len < ip_len + sizeof(struct udphdr)) return; // Malformed UDP

             struct udphdr* udp = reinterpret_cast<struct udphdr*>(packet + ip_len);
             
             // Check NatTable for UDP (Fast Path)
             ConnectionKey key{
                 static_cast<uint32_t>(ip->saddr),
                 static_cast<uint16_t>(udp->source),
                 static_cast<uint32_t>(ip->daddr),
                 static_cast<uint16_t>(udp->dest),
                 static_cast<uint8_t>(IPPROTO_UDP)
             };
             if (NatTable::instance()->get(key)) {
                 ConnectionEntry* entry = NatTable::instance()->get(key);
                 size_t payload_len = len - ip_len - sizeof(struct udphdr);
                 if (payload_len > 0) {
                     ssize_t sent = write(entry->upstream_fd, packet + ip_len + sizeof(struct udphdr), payload_len);
                     if (sent < 0) {
                         // Stale connection? Remove mapping so we can re-establish.
                         EpollLoop::instance()->removeFd(entry->upstream_fd); // Cleanup Epoll
                         NatTable::instance()->remove(key);
                     } else {
                         entry->last_activity_ms = get_now_ms();
                     }
                 }
             } else {
                 auto conn = zero::udp::UdpConnectionManager::instance()->get_or_create_connection(
                     ip->saddr, udp->source, ip->daddr, udp->dest
                 );
                 conn->on_tun_packet(packet + ip_len + sizeof(struct udphdr), len - ip_len - sizeof(struct udphdr));
             }
        }
    } else if (version == 6) {
        struct ip6_hdr* ip6 = reinterpret_cast<struct ip6_hdr*>(packet);
        if (ip6->ip6_nxt == IPPROTO_ICMPV6) {
            process_ipv6_icmp(packet, len, ip6);
        }
    }
}

}
}