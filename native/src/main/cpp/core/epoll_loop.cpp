#include "epoll_loop.h"
#include "socket_bridge.h"
#include "../tun/tun_io.h"
#include "../tcp/user_tcp.h"
#include "../tcp/user_tcp_v6.h"
#include "../udp/user_udp.h"
#include "../udp/user_udp_v6.h"
#include "garbage_collector.h"
#include "buffer_pool.h"
#include "../jni/vpn_protector.h"
#include <sys/epoll.h>
#include <unistd.h>
#include <android/log.h>
#include <vector>
#include <cstring>
#include <cerrno>
#include <map>
#include <ctime>

#define LOG_TAG "ZeroEpollLoop"

static uint64_t get_loop_now_ms() {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

#define NUM_WORKER_THREADS 4
#define MAX_EVENTS 64

namespace zero {
namespace core {

static EpollLoop* g_instance = nullptr;

EpollLoop* EpollLoop::instance() {
    if (!g_instance) {
        g_instance = new EpollLoop();
    }
    return g_instance;
}

EpollLoop::EpollLoop() : epoll_fd_(-1), tun_fd_(-1), running_(false), active_connections_(0), rx_accum_(0), tx_accum_(0), last_telemetry_ms_(0) {
    epoll_fd_ = epoll_create1(0);
    if (epoll_fd_ == -1) {
        LOGE("Failed to create epoll instance: %s", strerror(errno));
        return;
    }

    completion_event_fd_ = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (completion_event_fd_ == -1) {
        LOGE("Failed to create eventfd for connection completion: %s", strerror(errno));
        close(epoll_fd_);
        epoll_fd_ = -1;
        return;
    }

    // Add completion_event_fd_ to epoll
    addFd(completion_event_fd_, EPOLLIN | EPOLLET, [&](uint32_t events) {
        if (events & EPOLLIN) {
            process_connection_completion_events();
            process_generic_tasks(); // Handle generic tasks too
        }
    });

    connection_worker_pool_ = std::make_unique<ConnectionWorkerPool>(this, NUM_WORKER_THREADS);
}

EpollLoop::~EpollLoop() {
    if (epoll_fd_ != -1) {
        close(epoll_fd_);
    }
    if (completion_event_fd_ != -1) {
        close(completion_event_fd_);
    }
    std::lock_guard<std::mutex> lock(mutex_);
    for (auto& pair : handlers_) {
        delete pair.second;
    }
    handlers_.clear();
}

void EpollLoop::setTunFd(int fd) {
    tun_fd_ = fd;
}

bool EpollLoop::addFd(int fd, uint32_t events, EventHandler handler) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (epoll_fd_ == -1) return false;

    HandlerContext* ctx = new HandlerContext{fd, handler};
    struct epoll_event ev;
    ev.events = events;
    ev.data.ptr = ctx;

    if (epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, fd, &ev) == -1) {
        LOGE("epoll_ctl add failed for fd %d: %s", fd, strerror(errno));
        delete ctx;
        return false;
    }
    handlers_[fd] = ctx;
    return true;
}

bool EpollLoop::modifyFd(int fd, uint32_t events) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (epoll_fd_ == -1) return false;
    
    auto it = handlers_.find(fd);
    if (it == handlers_.end()) return false;

    HandlerContext* ctx = it->second;
    struct epoll_event ev;
    ev.events = events;
    ev.data.ptr = ctx;

    if (epoll_ctl(epoll_fd_, EPOLL_CTL_MOD, fd, &ev) == -1) {
        LOGE("epoll_ctl mod failed for fd %d: %s", fd, strerror(errno));
        return false;
    }
    return true;
}

bool EpollLoop::removeFd(int fd) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (epoll_fd_ == -1) return false;
    
    if (epoll_ctl(epoll_fd_, EPOLL_CTL_DEL, fd, nullptr) == -1) {
        LOGE("epoll_ctl del failed for fd %d: %s", fd, strerror(errno));
    }

    auto it = handlers_.find(fd);
    if (it != handlers_.end()) {
        HandlerContext* ctx = it->second;
        handlers_.erase(it);
        
        GarbageCollector::instance()->schedule_delete([ctx]() {
            delete ctx;
        });
    }
    return true;
}

void EpollLoop::increment_connections() { active_connections_++; }
void EpollLoop::decrement_connections() { active_connections_--; }
int EpollLoop::get_active_connections() const { return active_connections_; }

void EpollLoop::send_to_tun(const uint8_t* data, size_t len) {
    if (tun_fd_ == -1) return;

    std::lock_guard<std::mutex> lock(queue_mutex_);
    
    if (tun_output_queue_.empty()) {
        ssize_t n = write(tun_fd_, data, len);
        if (n == len) {
            rx_accum_ += n;
            return; 
        }
        
        if (n < 0 && (errno != EAGAIN && errno != EWOULDBLOCK)) {
            LOGE("Direct write to TUN failed: %s", strerror(errno));
            return;
        }
    }
    
    PacketBuffer* buf = BufferPool::instance()->acquire();
    if (len > BUFFER_SIZE) {
        LOGE("Packet too large for buffer pool: %zu", len);
        BufferPool::instance()->release(buf);
        return;
    }
    memcpy(buf->data, data, len);
    buf->len = len;
    
    tun_output_queue_.push_back(buf);
    modifyFd(tun_fd_, EPOLLIN | EPOLLOUT | EPOLLET);
}

void EpollLoop::process_tun_output() {
    std::lock_guard<std::mutex> lock(queue_mutex_);
    while (!tun_output_queue_.empty()) {
        PacketBuffer* buf = tun_output_queue_.front();
        ssize_t n = write(tun_fd_, buf->data, buf->len);
        
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break; 
            }
            LOGE("Write to TUN failed: %s", strerror(errno));
            tun_output_queue_.pop_front(); 
            BufferPool::instance()->release(buf);
        } else {
            rx_accum_ += n;
            tun_output_queue_.pop_front();
            BufferPool::instance()->release(buf);
        }
    }
    
    if (tun_output_queue_.empty()) {
        modifyFd(tun_fd_, EPOLLIN | EPOLLET);
    }
}

void EpollLoop::run() {
    if (epoll_fd_ == -1 || tun_fd_ == -1) {
        LOGE("EpollLoop not initialized properly");
        return;
    }

    running_ = true;
    std::vector<struct epoll_event> events(MAX_EVENTS);
    
    ScopedBuffer packet_buffer; 
    tun::TunIO tun(tun_fd_);

    auto write_cb = [](const uint8_t* data, size_t len) {
        EpollLoop::instance()->send_to_tun(data, len);
    };
    
    zero::tcp::TcpConnectionManager::instance()->set_tun_write_callback(write_cb);
    zero::tcp::TcpConnectionManagerV6::instance()->set_tun_write_callback(write_cb);
    zero::udp::UdpConnectionManager::instance()->set_tun_write_callback(write_cb);
    zero::udp::UdpConnectionManagerV6::instance()->set_tun_write_callback(write_cb);

    constexpr int BATCH_SIZE = 64;
    std::vector<std::unique_ptr<ScopedBuffer>> rx_buffers;
    rx_buffers.reserve(BATCH_SIZE);
    for (int i = 0; i < BATCH_SIZE; ++i) {
        rx_buffers.push_back(std::make_unique<ScopedBuffer>());
    }
    
    std::vector<uint8_t*> buf_ptrs(BATCH_SIZE);
    for (int i = 0; i < BATCH_SIZE; ++i) {
        buf_ptrs[i] = rx_buffers[i]->data();
    }
    std::vector<int> lengths(BATCH_SIZE);

    addFd(tun_fd_, EPOLLIN | EPOLLET, [&](uint32_t ev) {
        if (ev & EPOLLIN) {
            while (true) {
                int count = tun.read_packets(buf_ptrs.data(), lengths.data(), BATCH_SIZE, BUFFER_SIZE);
                if (count <= 0) {
                    if (count < 0 && errno != EAGAIN) LOGE("TUN Read Error: %s", strerror(errno));
                    break; 
                }
                
                for (int i = 0; i < count; ++i) {
                    tx_accum_ += lengths[i];
                    process_packet(buf_ptrs[i], lengths[i]);
                }
            }
        }
        if (ev & EPOLLOUT) {
            process_tun_output();
        }
    });

    LOGI("Starting Epoll Loop");
    
    int timeout_ms = 100; 
    int idle_count = 0;
    uint64_t last_cleanup_ms = 0;
    last_telemetry_ms_ = get_loop_now_ms();

    while (running_) {
        int n = epoll_wait(epoll_fd_, events.data(), MAX_EVENTS, timeout_ms);
        
        if (n == -1) {
            if (errno == EINTR) continue;
            LOGE("epoll_wait failed: %s", strerror(errno));
            break;
        }

        if (n == 0) {
            idle_count++;
            if (idle_count > 10) timeout_ms = 50; 
            if (idle_count > 20) timeout_ms = 100; 
        } else {
            idle_count = 0;
            timeout_ms = 10; 
        }

        for (int i = 0; i < n; ++i) {
            HandlerContext* ctx = static_cast<HandlerContext*>(events[i].data.ptr);
            if (ctx && ctx->handler) {
                ctx->handler(events[i].events);
            }
        }
        
        uint64_t now = get_loop_now_ms();
        if (now - last_cleanup_ms >= 100) {
            zero::tcp::TcpConnectionManager::instance()->cleanup_closed_connections();
            zero::tcp::TcpConnectionManagerV6::instance()->cleanup_closed_connections();
            zero::udp::UdpConnectionManager::instance()->cleanup_stale_connections(120000); 
            zero::udp::UdpConnectionManagerV6::instance()->cleanup_stale_connections(120000);
            last_cleanup_ms = now;
        }
        
        if (now - last_telemetry_ms_ >= 1000) {
            if (rx_accum_ > 0 || tx_accum_ > 0) {
                zero::jni::update_telemetry(rx_accum_, tx_accum_);
                rx_accum_ = 0;
                tx_accum_ = 0;
            }
            last_telemetry_ms_ = now;
        }

        GarbageCollector::instance()->cleanup();
        // process_connection_completion_events(); // Removed unconditional call
    }
    
    LOGI("Epoll Loop Stopped");
}

void EpollLoop::stop() {
    running_ = false;
}

void EpollLoop::notify_connection_setup_complete(std::shared_ptr<NativeVpnConnection> conn, ConnectionSetupResult result, int upstream_fd, int resolved_uid) {
    std::lock_guard<std::mutex> lock(completion_events_mutex_);
    completion_events_.push({conn, result, upstream_fd, resolved_uid});
    
    // Signal the eventfd
    uint64_t one = 1;
    ssize_t res = write(completion_event_fd_, &one, sizeof(one));
    if (res != sizeof(one)) {
        LOGE("Failed to write to completion_event_fd_: %s", strerror(errno));
    }
}

void EpollLoop::post(std::function<void()> task) {
    {
        std::lock_guard<std::mutex> lock(generic_tasks_mutex_);
        generic_tasks_.push(task);
    }
    // Signal eventfd to wake up loop
    uint64_t one = 1;
    ssize_t res = write(completion_event_fd_, &one, sizeof(one));
    if (res != sizeof(one)) {
        LOGE("Failed to write to completion_event_fd_ (post): %s", strerror(errno));
    }
}

void EpollLoop::process_generic_tasks() {
    std::queue<std::function<void()>> tasks;
    {
        std::lock_guard<std::mutex> lock(generic_tasks_mutex_);
        std::swap(tasks, generic_tasks_);
    }
    
    while (!tasks.empty()) {
        auto task = tasks.front();
        tasks.pop();
        if (task) {
            try {
                task();
            } catch (const std::exception& e) {
                LOGE("Epoll generic task exception: %s", e.what());
            } catch (...) {
                LOGE("Epoll generic task unknown exception");
            }
        }
    }
}

void EpollLoop::process_connection_completion_events() {
    uint64_t one;
    ssize_t res = read(completion_event_fd_, &one, sizeof(one)); 
    if (res != sizeof(one)) {
        if (errno != EAGAIN && errno != EWOULDBLOCK) {
            LOGE("Failed to read from completion_event_fd_: %s", strerror(errno));
        }
    }

    std::queue<ConnectionCompletionEvent> local_events;
    {
        std::lock_guard<std::mutex> lock(completion_events_mutex_);
        std::swap(local_events, completion_events_);
    }

    while (!local_events.empty()) {
        ConnectionCompletionEvent event = local_events.front();
        local_events.pop();
        if (event.conn_ptr) {
            event.conn_ptr->complete_setup(event.result, event.upstream_fd, event.resolved_uid);
        }
    }
}

}
}