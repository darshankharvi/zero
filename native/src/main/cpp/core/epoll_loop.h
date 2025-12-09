#pragma once

#include <functional>
#include <atomic>
#include <map>
#include <cstdint>
#include <vector>
#include <deque>
#include <mutex>
#include <queue> // For std::queue
#include <sys/eventfd.h> // For eventfd

#include "buffer_pool.h"
#include "connection_worker_pool.h" // Include for ConnectionWorkerPool and ConnectionSetupResult

namespace zero {
namespace core {

using EventHandler = std::function<void(uint32_t events)>;

// Structure to hold results from worker pool to be processed by EpollLoop
struct ConnectionCompletionEvent {
    std::shared_ptr<NativeVpnConnection> conn_ptr;
    ConnectionSetupResult result;
    int upstream_fd;
    int resolved_uid;
};

class EpollLoop {
public:
    static EpollLoop* instance();

    EpollLoop();
    ~EpollLoop();
    
    void setTunFd(int fd);
    bool addFd(int fd, uint32_t events, EventHandler handler);
    bool modifyFd(int fd, uint32_t events);
    bool removeFd(int fd);
    void run();
    void stop();
    
    void send_to_tun(const uint8_t* data, size_t len);
    
    void increment_connections();
    void decrement_connections();
    int get_active_connections() const;

    // Method to be called by worker threads to notify EpollLoop
    void notify_connection_setup_complete(std::shared_ptr<NativeVpnConnection> conn, ConnectionSetupResult result, int upstream_fd, int resolved_uid);

    // Post a generic task to be executed on the Epoll thread
    void post(std::function<void()> task);

    // Getter for the connection worker pool
    ConnectionWorkerPool* get_connection_worker_pool() { return connection_worker_pool_.get(); }

private:
    int epoll_fd_;
    int tun_fd_;
    std::atomic<bool> running_;
    std::atomic<int> active_connections_;
    
    struct HandlerContext {
        int fd;
        EventHandler handler;
    };
    
    std::map<int, HandlerContext*> handlers_;
    std::mutex mutex_;
    
    std::deque<PacketBuffer*> tun_output_queue_;
    std::mutex queue_mutex_;
    
    void process_tun_output();
    void process_connection_completion_events(); 
    void process_generic_tasks(); // New helper

    uint64_t rx_accum_; 
    uint64_t tx_accum_; 
    uint64_t last_telemetry_ms_;

    // Connection completion notification members
    int completion_event_fd_; 
    std::queue<ConnectionCompletionEvent> completion_events_; 
    std::mutex completion_events_mutex_; 

    // Generic task queue
    std::queue<std::function<void()>> generic_tasks_;
    std::mutex generic_tasks_mutex_;

    std::unique_ptr<ConnectionWorkerPool> connection_worker_pool_; 
};

}
}
