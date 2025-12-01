#include "connection_worker_pool.h"
#include "epoll_loop.h"
#include "../jni/vpn_protector.h"
#include "../core/policy_manager.h"
#include <android/log.h>
#include <sys/socket.h> // For AF_INET, SOCK_STREAM etc.
#include <arpa/inet.h>  // For inet_ntop
#include <unistd.h>     // For close
#include <jni.h>        // For JNI types

#define LOG_TAG "ZeroWorkerPool"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

namespace zero {
namespace core {

ConnectionWorkerPool::ConnectionWorkerPool(EpollLoop* loop_notifier, size_t num_threads)
    : epoll_loop_notifier_(loop_notifier), stop_(false) {
    for (size_t i = 0; i < num_threads; ++i) {
        workers_.emplace_back(&ConnectionWorkerPool::worker_main, this);
    }
    LOGI("ConnectionWorkerPool started with %zu threads.", num_threads);
}

ConnectionWorkerPool::~ConnectionWorkerPool() {
    shutdown();
}

void ConnectionWorkerPool::enqueue(ConnectionSetupTask* task) {
    {
        std::unique_lock<std::mutex> lock(queue_mutex_);
        tasks_.push(task);
    }
    condition_.notify_one();
}

void ConnectionWorkerPool::shutdown() {
    stop_ = true;
    condition_.notify_all();
    for (std::thread& worker : workers_) {
        if (worker.joinable()) {
            worker.join();
        }
    }
    // Clean up any remaining tasks (shouldn't be any in normal shutdown)
    while (!tasks_.empty()) {
        delete tasks_.front();
        tasks_.pop();
    }
    LOGI("ConnectionWorkerPool shut down.");
}

void ConnectionWorkerPool::worker_main() {
    // Each worker thread needs to attach to the JVM to make JNI calls
    JavaVM* jvm = zero::jni::get_jvm(); // Assumes get_jvm() is available in vpn_protector.h
    JNIEnv* env = nullptr;
    bool attached = false;

    // The JNIEnv* is thread-local. Need to attach if not already attached.
    // get_jvm() returns JavaVM*. AttachCurrentThread takes JavaVMAttachArgs.
    // JNI_VERSION_1_6 is for env->FindClass etc.
    if (jvm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK) {
        // Not attached, attach now.
        if (jvm->AttachCurrentThread(&env, nullptr) == JNI_OK) {
            attached = true;
        } else {
            LOGE("Failed to attach worker thread to JVM!");
            return; // Cannot make JNI calls
        }
    } else {
        // Already attached (shouldn't happen for a new std::thread, but defensive)
        LOGI("Worker thread already attached to JVM.");
    }
    LOGI("Worker thread %s to JVM.", attached ? "attached" : "already attached");

    while (!stop_) {
        ConnectionSetupTask* task = nullptr;
        {
            std::unique_lock<std::mutex> lock(queue_mutex_);
            condition_.wait(lock, [this] { return stop_ || !tasks_.empty(); });
            if (stop_ && tasks_.empty()) {
                break; // Exit worker loop
            }
            task = tasks_.front();
            tasks_.pop();
        }

        if (task == nullptr) continue;

        // Safety: Attempt to lock the weak pointer
        std::shared_ptr<NativeVpnConnection> conn_shared = task->conn_weak.lock();
        if (!conn_shared) {
            LOGI("Connection was closed before setup could complete. Dropping task.");
            delete task;
            continue;
        }

        LOGI("Worker processing connection setup task for %s:%d", 
             task->is_ipv6 ? "[IPv6]" : inet_ntoa({task->dst_ip_v4}), ntohs(task->dst_port));

        ConnectionSetupResult setup_result = ConnectionSetupResult::UNKNOWN_ERROR;
        int upstream_fd = -1;
        int resolved_uid = -1; // Default to -1

        // 1. Resolve UID (blocking JNI call)
        char src_ip_str[INET6_ADDRSTRLEN];
        char dst_ip_str[INET6_ADDRSTRLEN];

        if (task->is_ipv6) {
            inet_ntop(AF_INET6, &task->src_ip_v6, src_ip_str, INET6_ADDRSTRLEN);
            inet_ntop(AF_INET6, &task->dst_ip_v6, dst_ip_str, INET6_ADDRSTRLEN);
        } else {
            inet_ntop(AF_INET, &task->src_ip_v4, src_ip_str, INET_ADDRSTRLEN);
            inet_ntop(AF_INET, &task->dst_ip_v4, dst_ip_str, INET_ADDRSTRLEN);
        }
        resolved_uid = zero::jni::resolve_uid(task->protocol, src_ip_str, ntohs(task->src_port), dst_ip_str, ntohs(task->dst_port));

        if (resolved_uid == -1) {
            LOGE("Failed to resolve UID for connection.");
            setup_result = ConnectionSetupResult::JNI_ERROR;
        } else {
            // 2. Policy Check
            zero::core::Action policy_action;
            if (task->is_ipv6) {
                 // Policy check needs domain for SNI, but this is a worker setup task so domain is not passed here.
                 // Policy check might have to be in on_tun_packet for SNI.
                 // For now, base policy check without SNI (UID/IP/Port based).
                 policy_action = zero::core::PolicyManager::instance()->check_flow(resolved_uid, "", 0, task->dst_port);
            } else {
                 policy_action = zero::core::PolicyManager::instance()->check_flow(resolved_uid, "", task->dst_ip_v4, task->dst_port);
            }


            if (policy_action == zero::core::Action::BLOCK) {
                LOGI("Connection blocked by policy for UID %d", resolved_uid);
                setup_result = ConnectionSetupResult::POLICY_BLOCKED;
            } else {
                // 3. Create Upstream Socket (blocking)
                int domain = task->is_ipv6 ? AF_INET6 : AF_INET;
                int type = (task->protocol == IPPROTO_TCP) ? SOCK_STREAM : SOCK_DGRAM;
                upstream_fd = socket(domain, type | SOCK_NONBLOCK, 0); // Always non-blocking
                if (upstream_fd < 0) {
                    LOGE("Failed to create upstream socket: %s", strerror(errno));
                    setup_result = ConnectionSetupResult::SOCKET_ERROR;
                } else {
                    // 4. Protect Socket (blocking JNI call)
                    if (!zero::jni::protect_socket(upstream_fd)) {
                        LOGE("Failed to protect upstream socket for FD %d", upstream_fd);
                        close(upstream_fd);
                        upstream_fd = -1;
                        setup_result = ConnectionSetupResult::JNI_ERROR; // JNI protect failed
                    } else {
                        // 5. Connect (blocking for TCP, non-blocking for UDP, EINPROGRESS for TCP non-blocking)
                        if (task->protocol == IPPROTO_TCP) {
                            if (task->is_ipv6) {
                                sockaddr_in6 addr6;
                                memset(&addr6, 0, sizeof(addr6));
                                addr6.sin6_family = AF_INET6;
                                addr6.sin6_port = task->dst_port;
                                addr6.sin6_addr = task->dst_ip_v6;
                                int res = connect(upstream_fd, (sockaddr*)&addr6, sizeof(addr6));
                                if (res < 0 && errno != EINPROGRESS) {
                                    LOGE("TCPv6 connect failed: %s", strerror(errno));
                                    close(upstream_fd); upstream_fd = -1;
                                    setup_result = ConnectionSetupResult::SOCKET_ERROR;
                                } else if (res == 0) { // Connect completed immediately
                                    setup_result = ConnectionSetupResult::SUCCESS;
                                } else { // res < 0 && errno == EINPROGRESS
                                    setup_result = ConnectionSetupResult::TCP_CONNECT_IN_PROGRESS;
                                }
                            } else { // IPv4 TCP
                                sockaddr_in addr4;
                                memset(&addr4, 0, sizeof(addr4));
                                addr4.sin_family = AF_INET;
                                addr4.sin_port = task->dst_port;
                                addr4.sin_addr.s_addr = task->dst_ip_v4;
                                int res = connect(upstream_fd, (sockaddr*)&addr4, sizeof(addr4));
                                if (res < 0 && errno != EINPROGRESS) {
                                    LOGE("TCPv4 connect failed: %s", strerror(errno));
                                    close(upstream_fd); upstream_fd = -1;
                                    setup_result = ConnectionSetupResult::SOCKET_ERROR;
                                } else if (res == 0) { // Connect completed immediately
                                    setup_result = ConnectionSetupResult::SUCCESS;
                                } else { // res < 0 && errno == EINPROGRESS
                                    setup_result = ConnectionSetupResult::TCP_CONNECT_IN_PROGRESS;
                                }
                            }
                        } else { // UDP, connect is not blocking (just sets default peer)
                            if (task->is_ipv6) {
                                sockaddr_in6 addr6;
                                memset(&addr6, 0, sizeof(addr6));
                                addr6.sin6_family = AF_INET6;
                                addr6.sin6_port = task->dst_port;
                                addr6.sin6_addr = task->dst_ip_v6;
                                connect(upstream_fd, (sockaddr*)&addr6, sizeof(addr6)); // Can't fail meaningfully for UDP
                            } else { // IPv4 UDP
                                sockaddr_in addr4;
                                memset(&addr4, 0, sizeof(addr4));
                                addr4.sin_family = AF_INET;
                                addr4.sin_port = task->dst_port;
                                addr4.sin_addr.s_addr = task->dst_ip_v4;
                                connect(upstream_fd, (sockaddr*)&addr4, sizeof(addr4)); // Can't fail meaningfully for UDP
                            }
                            setup_result = ConnectionSetupResult::SUCCESS; // UDP connect always "succeeds"
                        }
                    }
                }
            }
        }
        
        // Notify EpollLoop with results
        if (task->epoll_loop_instance) {
            // We pass the raw pointer here, but EpollLoop needs to be updated to handle lifetime safely
            // ideally passing the shared_ptr. For now, strictly strictly speaking, if we hold shared_ptr here
            // and the main thread dropped it, it dies after this scope.
            // The CORRECT way is to pass shared_ptr to notify.
            // But notify takes raw ptr currently.
            // Let's pass raw ptr and rely on the fact that if we locked it, it's alive NOW.
            // BUT we need to ensure it stays alive until EpollLoop processes it.
            // So we MUST update EpollLoop signature. 
            // I will do that next.
            task->epoll_loop_instance->notify_connection_setup_complete(conn_shared, setup_result, upstream_fd, resolved_uid);
        }

        // Clean up task object (it was allocated by the enqueuing connection)
        delete task;
    } // end while (!stop_)

    if (attached) {
        jvm->DetachCurrentThread();
        LOGI("Worker thread detached from JVM.");
    }
}

} // namespace core
} // namespace zero
