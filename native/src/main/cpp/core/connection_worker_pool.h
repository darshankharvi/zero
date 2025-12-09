#pragma once

#include <functional>
#include <vector>
#include <queue>
#include <thread>
#include <mutex>
#include <condition_variable>
#include <atomic>
#include <cstdint> // For uint8_t etc.
#include <arpa/inet.h> // For in6_addr

#include <memory> // For shared_ptr, weak_ptr, enable_shared_from_this

namespace zero {
namespace core {

// Forward declaration of EpollLoop
class EpollLoop;

// Forward declarations for connection types
namespace tcp { class TcpProxyConnection; class TcpProxyConnectionV6; }
namespace udp { class UdpProxyConnection; class UdpProxyConnectionV6; }

// Enum for connection setup results
enum class ConnectionSetupResult {
    SUCCESS,
    POLICY_BLOCKED,
    SOCKET_ERROR,
    JNI_ERROR,
    UNKNOWN_ERROR,
    // For TCP, EINPROGRESS means setup is still pending upstream connect on epoll_loop
    TCP_CONNECT_IN_PROGRESS 
};

// Base class for connection objects that need asynchronous setup
class NativeVpnConnection : public std::enable_shared_from_this<NativeVpnConnection> {
public:
    virtual ~NativeVpnConnection() = default;
    virtual void complete_setup(ConnectionSetupResult result, int upstream_fd, int resolved_uid) = 0;
    virtual int get_protocol() const = 0;
    virtual uint32_t get_src_ip_v4() const { return 0; } // For logging
    virtual uint32_t get_dst_ip_v4() const { return 0; } // For logging
    virtual void get_src_ip_v6(in6_addr& out) const {}
    virtual void get_dst_ip_v6(in6_addr& out) const {}
    virtual uint16_t get_src_port() const = 0;
    virtual uint16_t get_dst_port() const = 0;
};

// Task object for connection setup
struct ConnectionSetupTask {
    std::weak_ptr<NativeVpnConnection> conn_weak; // Weak pointer for safety
    EpollLoop* epoll_loop_instance; // Pointer to EpollLoop to notify on completion
    
    // Data required for JNI calls and policy check
    int protocol;
    uint32_t src_ip_v4; // Or v6_addr
    uint16_t src_port;
    uint32_t dst_ip_v4; // Or v6_addr
    uint16_t dst_port;
    bool is_ipv6;
    in6_addr src_ip_v6;
    in6_addr dst_ip_v6;
};

// Worker Pool for blocking connection setup tasks
class ConnectionWorkerPool {
public:
    ConnectionWorkerPool(EpollLoop* loop_notifier, size_t num_threads = 2);
    ~ConnectionWorkerPool();

    void enqueue(ConnectionSetupTask* task);
    void enqueue_generic(std::function<void()> task); // New generic task support
    void shutdown();

private:
    void worker_main();

    EpollLoop* epoll_loop_notifier_; // How workers notify EpollLoop
    std::vector<std::thread> workers_;
    std::queue<ConnectionSetupTask*> tasks_;
    std::queue<std::function<void()>> generic_tasks_; // New generic queue
    std::mutex queue_mutex_;
    std::condition_variable condition_;
    std::atomic<bool> stop_;
};

} // namespace core
} // namespace zero
