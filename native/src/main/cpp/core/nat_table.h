#pragma once

#include "connection_entry.h"
#include <unordered_map>
#include <mutex>
#include <vector>

namespace zero {
namespace core {

class NatTable {
public:
    static NatTable* instance();

    NatTable();
    ~NatTable();

    ConnectionEntry* get(const ConnectionKey& key);
    ConnectionKey* get_key_by_fd(int fd);
    
    void put(const ConnectionKey& key, const ConnectionEntry& entry);
    void remove(const ConnectionKey& key);
    
    // Clean up stale connections
    void cleanup(uint64_t now_ms, uint64_t timeout_ms);
    
    // Forcefully clear all connections
    void clear();

    // Ephemeral port allocation (simplified)
    uint16_t allocate_ephemeral_port();

private:
    std::unordered_map<ConnectionKey, ConnectionEntry, ConnectionKeyHash> table_;
    std::unordered_map<int, ConnectionKey> fd_map_; // Reverse mapping
    std::mutex mutex_; // Protects table_ and fd_map_
    
    uint16_t next_ephemeral_port_;
};

}
}
