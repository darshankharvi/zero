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
// Force disable verbose logs for performance even in Debug
#define LOGI(...)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

#include <unordered_map>
#include <cstdio>
#include <mutex>
#include <cstring> // For strtok, strchr
#include <ctime>   // For clock_gettime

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

void ConnectionWorkerPool::enqueue_generic(std::function<void()> task) {
    {
        std::unique_lock<std::mutex> lock(queue_mutex_);
        generic_tasks_.push(task);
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
    while (!generic_tasks_.empty()) {
        generic_tasks_.pop();
    }
    LOGI("ConnectionWorkerPool shut down.");
}

void ConnectionWorkerPool::worker_main() {
    // Each worker thread needs to attach to the JVM to make JNI calls
    JavaVM* jvm = zero::jni::get_jvm(); 
    JNIEnv* env = nullptr;
    bool attached = false;

    if (jvm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK) {
        if (jvm->AttachCurrentThread(&env, nullptr) == JNI_OK) {
            attached = true;
        } else {
            LOGE("Failed to attach worker thread to JVM!");
            return; 
        }
    }

    while (!stop_) {
        ConnectionSetupTask* task = nullptr;
        std::function<void()> generic_task;
        
        {
            std::unique_lock<std::mutex> lock(queue_mutex_);
            condition_.wait(lock, [this] { 
                return stop_ || !tasks_.empty() || !generic_tasks_.empty(); 
            });

            if (stop_ && tasks_.empty() && generic_tasks_.empty()) {
                break; 
            }

            if (!generic_tasks_.empty()) {
                generic_task = generic_tasks_.front();
                generic_tasks_.pop();
            } else if (!tasks_.empty()) {
                task = tasks_.front();
                tasks_.pop();
            }
        }

        // Prioritize generic tasks (Analysis)
        if (generic_task) {
            try {
                generic_task();
            } catch (const std::exception& e) {
                LOGE("Worker generic task exception: %s", e.what());
            } catch (...) {
                LOGE("Worker generic task unknown exception");
            }
            continue;
        }

        if (task == nullptr) continue;

        // Safety: Attempt to lock the weak pointer
        std::shared_ptr<NativeVpnConnection> conn_shared = task->conn_weak.lock();
        if (!conn_shared) {
            // LOGI("Connection was closed before setup could complete. Dropping task."); // Reduce log spam
            delete task;
            continue;
        }

        // ... Existing Connection Setup Logic ...
        
        ConnectionSetupResult setup_result = ConnectionSetupResult::UNKNOWN_ERROR;
        int upstream_fd = -1;
        int resolved_uid = -1;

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
            zero::core::Action policy_action;
            if (task->is_ipv6) {
                 policy_action = zero::core::PolicyManager::instance()->check_flow(resolved_uid, "", 0, task->dst_port);
            } else {
                 policy_action = zero::core::PolicyManager::instance()->check_flow(resolved_uid, "", task->dst_ip_v4, task->dst_port);
            }

            if (policy_action == zero::core::Action::BLOCK) {
                setup_result = ConnectionSetupResult::POLICY_BLOCKED;
            } else {
                int domain = task->is_ipv6 ? AF_INET6 : AF_INET;
                int type = (task->protocol == IPPROTO_TCP) ? SOCK_STREAM : SOCK_DGRAM;
                upstream_fd = socket(domain, type | SOCK_NONBLOCK, 0); 
                if (upstream_fd < 0) {
                    setup_result = ConnectionSetupResult::SOCKET_ERROR;
                } else {
                    if (!zero::jni::protect_socket(upstream_fd)) {
                        close(upstream_fd);
                        upstream_fd = -1;
                        setup_result = ConnectionSetupResult::JNI_ERROR; 
                    } else {
                        if (task->protocol == IPPROTO_TCP) {
                            if (task->is_ipv6) {
                                sockaddr_in6 addr6;
                                memset(&addr6, 0, sizeof(addr6));
                                addr6.sin6_family = AF_INET6;
                                addr6.sin6_port = task->dst_port;
                                addr6.sin6_addr = task->dst_ip_v6;
                                int res = connect(upstream_fd, (sockaddr*)&addr6, sizeof(addr6));
                                if (res < 0 && errno != EINPROGRESS) {
                                    close(upstream_fd); upstream_fd = -1;
                                    setup_result = ConnectionSetupResult::SOCKET_ERROR;
                                } else if (res == 0) {
                                    setup_result = ConnectionSetupResult::SUCCESS;
                                } else { 
                                    setup_result = ConnectionSetupResult::TCP_CONNECT_IN_PROGRESS;
                                }
                            } else { 
                                sockaddr_in addr4;
                                memset(&addr4, 0, sizeof(addr4));
                                addr4.sin_family = AF_INET;
                                addr4.sin_port = task->dst_port;
                                addr4.sin_addr.s_addr = task->dst_ip_v4;
                                int res = connect(upstream_fd, (sockaddr*)&addr4, sizeof(addr4));
                                if (res < 0 && errno != EINPROGRESS) {
                                    close(upstream_fd); upstream_fd = -1;
                                    setup_result = ConnectionSetupResult::SOCKET_ERROR;
                                } else if (res == 0) { 
                                    setup_result = ConnectionSetupResult::SUCCESS;
                                } else { 
                                    setup_result = ConnectionSetupResult::TCP_CONNECT_IN_PROGRESS;
                                }
                            }
                        } else { 
                            if (task->is_ipv6) {
                                sockaddr_in6 addr6;
                                memset(&addr6, 0, sizeof(addr6));
                                addr6.sin6_family = AF_INET6;
                                addr6.sin6_port = task->dst_port;
                                addr6.sin6_addr = task->dst_ip_v6;
                                connect(upstream_fd, (sockaddr*)&addr6, sizeof(addr6)); 
                            } else { 
                                sockaddr_in addr4;
                                memset(&addr4, 0, sizeof(addr4));
                                addr4.sin_family = AF_INET;
                                addr4.sin_port = task->dst_port;
                                addr4.sin_addr.s_addr = task->dst_ip_v4;
                                connect(upstream_fd, (sockaddr*)&addr4, sizeof(addr4)); 
                            }
                            setup_result = ConnectionSetupResult::SUCCESS; 
                        }
                    }
                }
            }
        }
        
        if (task->epoll_loop_instance) {
            task->epoll_loop_instance->notify_connection_setup_complete(conn_shared, setup_result, upstream_fd, resolved_uid);
        }

        delete task;
    } 

    if (attached) {
        jvm->DetachCurrentThread();
    }
}

} // namespace core
} // namespace zero