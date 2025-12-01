#pragma once

#include <vector>
#include <mutex>
#include <memory>
#include <stack>

namespace zero {
namespace core {

// Fixed size buffer for standard MTU + overhead
constexpr size_t BUFFER_SIZE = 65536;

struct PacketBuffer {
    uint8_t data[BUFFER_SIZE];
    size_t len;
};

class BufferPool {
public:
    static BufferPool* instance() {
        static BufferPool instance;
        return &instance;
    }

    PacketBuffer* acquire() {
        std::lock_guard<std::mutex> lock(mutex_);
        if (pool_.empty()) {
            return new PacketBuffer();
        } else {
            PacketBuffer* buf = pool_.top();
            pool_.pop();
            return buf;
        }
    }

    void release(PacketBuffer* buf) {
        if (!buf) return;
        std::lock_guard<std::mutex> lock(mutex_);
        if (pool_.size() < MAX_POOL_SIZE) {
            pool_.push(buf);
        } else {
            delete buf;
        }
    }

private:
    BufferPool() = default;
    ~BufferPool() {
        while (!pool_.empty()) {
            delete pool_.top();
            pool_.pop();
        }
    }

    std::stack<PacketBuffer*> pool_;
    std::mutex mutex_;
    static constexpr size_t MAX_POOL_SIZE = 128; // ~8MB cache
};

// RAII Helper
class ScopedBuffer {
public:
    ScopedBuffer() : buf_(BufferPool::instance()->acquire()) {}
    ~ScopedBuffer() { BufferPool::instance()->release(buf_); }
    
    PacketBuffer* get() { return buf_; }
    uint8_t* data() { return buf_->data; }
    
private:
    PacketBuffer* buf_;
};

}
}
