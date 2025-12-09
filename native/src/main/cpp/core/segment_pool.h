#pragma once

#include <vector>
#include <queue>
#include <mutex>
#include <memory>
#include <cstring>

namespace zero {
namespace core {

constexpr size_t SEGMENT_SIZE = 2048; // Typical MTU 1500 fits here comfortably

struct PooledSegment {
    uint8_t data[SEGMENT_SIZE];
    size_t len;
};

class SegmentPool {
public:
    static SegmentPool& instance() {
        static SegmentPool inst;
        return inst;
    }

    PooledSegment* acquire() {
        std::lock_guard<std::mutex> lock(mutex_);
        if (pool_.empty()) {
            return new PooledSegment();
        }
        PooledSegment* seg = pool_.front();
        pool_.pop();
        return seg;
    }

    void release(PooledSegment* seg) {
        if (!seg) return;
        std::lock_guard<std::mutex> lock(mutex_);
        if (pool_.size() < 1024) { // Cap pool size ~2MB
            pool_.push(seg);
        } else {
            delete seg;
        }
    }

private:
    SegmentPool() = default;
    ~SegmentPool() {
        while (!pool_.empty()) {
            delete pool_.front();
            pool_.pop();
        }
    }
    
    std::queue<PooledSegment*> pool_;
    std::mutex mutex_;
};

// RAII Wrapper
class ScopedSegment {
public:
    ScopedSegment() : seg_(SegmentPool::instance().acquire()) {
        seg_->len = 0;
    }
    ~ScopedSegment() {
        SegmentPool::instance().release(seg_);
    }
    
    // Copy constructor logic: Acquire new
    ScopedSegment(const ScopedSegment& other) : seg_(SegmentPool::instance().acquire()) {
        if (other.seg_) {
            std::memcpy(seg_->data, other.seg_->data, other.seg_->len);
            seg_->len = other.seg_->len;
        }
    }
    
    // Move constructor
    ScopedSegment(ScopedSegment&& other) noexcept : seg_(other.seg_) {
        other.seg_ = nullptr;
    }
    
    // Assignment
    ScopedSegment& operator=(const ScopedSegment& other) {
        if (this != &other) {
            if (seg_->len < other.seg_->len) {
                // If current buffer is too small (static size), it's fine as they are fixed.
            }
            std::memcpy(seg_->data, other.seg_->data, other.seg_->len);
            seg_->len = other.seg_->len;
        }
        return *this;
    }

    uint8_t* data() { return seg_ ? seg_->data : nullptr; }
    size_t size() const { return seg_ ? seg_->len : 0; }
    void set_size(size_t s) { if (seg_) seg_->len = s; }
    
    // Allow copying data in
    void assign(const uint8_t* d, size_t l) {
        if (!seg_) return;
        size_t copy_len = (l > SEGMENT_SIZE) ? SEGMENT_SIZE : l;
        std::memcpy(seg_->data, d, copy_len);
        seg_->len = copy_len;
    }

private:
    PooledSegment* seg_;
};

}
}