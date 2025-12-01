#include "nat_table.h"
#include <unistd.h> // for close()
#include <android/log.h>

#define LOG_TAG "ZeroNatTable"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)

namespace zero {
namespace core {

static NatTable* g_instance = nullptr;

NatTable* NatTable::instance() {
    if (!g_instance) {
        g_instance = new NatTable();
    }
    return g_instance;
}

NatTable::NatTable() : next_ephemeral_port_(10000) {}

NatTable::~NatTable() {
    std::lock_guard<std::mutex> lock(mutex_);
    for (auto& pair : table_) {
        if (pair.second.upstream_fd != -1) {
            close(pair.second.upstream_fd);
        }
    }
    table_.clear();
}

ConnectionEntry* NatTable::get(const ConnectionKey& key) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = table_.find(key);
    if (it != table_.end()) {
        return &it->second;
    }
    return nullptr;
}

ConnectionKey* NatTable::get_key_by_fd(int fd) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = fd_map_.find(fd);
    if (it != fd_map_.end()) {
        return &it->second;
    }
    return nullptr;
}

void NatTable::put(const ConnectionKey& key, const ConnectionEntry& entry) {
    std::lock_guard<std::mutex> lock(mutex_);
    // If replacing, remove old FD mapping if FD changed (unlikely in this flow but safe)
    auto it = table_.find(key);
    if (it != table_.end()) {
        if (it->second.upstream_fd != -1 && it->second.upstream_fd != entry.upstream_fd) {
             fd_map_.erase(it->second.upstream_fd);
        }
    }
    
    table_[key] = entry;
    if (entry.upstream_fd != -1) {
        fd_map_[entry.upstream_fd] = key;
    }
}

void NatTable::remove(const ConnectionKey& key) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = table_.find(key);
    if (it != table_.end()) {
        if (it->second.upstream_fd != -1) {
            fd_map_.erase(it->second.upstream_fd);
            close(it->second.upstream_fd);
        }
        table_.erase(it);
    }
}

void NatTable::cleanup(uint64_t now_ms, uint64_t timeout_ms) {
    std::lock_guard<std::mutex> lock(mutex_);
    for (auto it = table_.begin(); it != table_.end(); ) {
        if (now_ms - it->second.last_activity_ms > timeout_ms) {
            // LOGI("Cleaning up stale connection: %d", it->second.upstream_fd);
            if (it->second.upstream_fd != -1) {
                fd_map_.erase(it->second.upstream_fd);
                close(it->second.upstream_fd);
            }
            it = table_.erase(it);
        } else {
            ++it;
        }
    }
}

void NatTable::clear() {
    std::lock_guard<std::mutex> lock(mutex_);
    for (auto& pair : table_) {
        if (pair.second.upstream_fd != -1) {
            close(pair.second.upstream_fd);
        }
    }
    table_.clear();
    fd_map_.clear();
}

uint16_t NatTable::allocate_ephemeral_port() {
    std::lock_guard<std::mutex> lock(mutex_);
    // Very simple allocation strategy for now
    // In production, need to check for collisions
    uint16_t port = next_ephemeral_port_++;
    if (next_ephemeral_port_ > 60000) {
        next_ephemeral_port_ = 10000;
    }
    return port;
}

}
}
