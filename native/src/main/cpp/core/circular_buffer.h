#pragma once
#include <vector>
#include <algorithm>
#include <cstdint>
#include <sys/uio.h> // For iovec

namespace zero {
namespace core {

/**
 * @brief A dynamic Circular Buffer (Ring Buffer) optimized for Network I/O.
 * 
 * Features:
 * - O(1) writes (amortized if resizing needed)
 * - O(1) reads/consumes (no memory shifting)
 * - Direct iovec support for writev() system calls (Zero-Copy output)
 */
class CircularBuffer {
public:
    explicit CircularBuffer(size_t capacity = 65536, size_t max_capacity = 1024 * 1024) 
        : buffer_(capacity), head_(0), tail_(0), size_(0), max_capacity_(max_capacity) {}

    size_t size() const { return size_; }
    size_t capacity() const { return buffer_.size(); }
    bool empty() const { return size_ == 0; }
    
    /**
     * @brief Writes data into the buffer. Resizes if necessary.
     */
    size_t write(const uint8_t* data, size_t len) {
        if (len == 0) return 0;
        
        // Sanity check for massive inputs (likely corruption)
        if (len > max_capacity_) {
            // Log error? For now just cap to max_capacity to prevent OOM
            len = max_capacity_; 
        }
        
        // Auto-resize if space is insufficient
        if (capacity() - size_ < len) {
            size_t needed = size_ + len;
            size_t double_cap = capacity() * 2;
            size_t new_cap = (double_cap > needed) ? double_cap : needed; // Manual max to avoid type issues
            
            if (new_cap > max_capacity_) {
                new_cap = max_capacity_;
            }
            
            if (new_cap > capacity()) {
                resize(new_cap);
            }
        }
        
        size_t available = capacity() - size_;
        if (available < len) {
            // Buffer full (at max capacity). Apply backpressure (drop/partial write).
            // For a proxy, dropping upstream data is bad, but better than crashing.
            // Ideally caller checks available space.
            len = available;
            if (len == 0) return 0;
        }

        size_t cap = capacity();
        size_t first_chunk = std::min(len, cap - tail_);
        std::copy(data, data + first_chunk, buffer_.begin() + tail_);
        tail_ = (tail_ + first_chunk) % cap;

        if (len > first_chunk) {
            size_t second_chunk = len - first_chunk;
            std::copy(data + first_chunk, data + len, buffer_.begin());
            tail_ = second_chunk;
        }

        size_ += len;
        return len;
    }

    int get_read_vectors(struct iovec* iov) {
        if (size_ == 0) return 0;

        size_t cap = capacity();
        size_t first_chunk_len = std::min(size_, cap - head_);

        iov[0].iov_base = &buffer_[head_];
        iov[0].iov_len = first_chunk_len;

        if (size_ > first_chunk_len) {
            iov[1].iov_base = &buffer_[0];
            iov[1].iov_len = size_ - first_chunk_len;
            return 2;
        }
        return 1;
    }

    /**
     * @brief Advances the head pointer after data has been successfully written to the socket.
     */
    void consume(size_t len) {
        if (len > size_) len = size_;
        head_ = (head_ + len) % capacity();
        size_ -= len;
        
        if (size_ == 0) {
            head_ = 0;
            tail_ = 0;
        }
        
        // Shrink logic could go here (e.g. if size < cap/4, shrink), but let's keep it simple.
    }

    void clear() {
        head_ = 0;
        tail_ = 0;
        size_ = 0;
    }

private:
    void resize(size_t new_cap) {
        std::vector<uint8_t> new_buf(new_cap);
        size_t cap = capacity();
        size_t first_chunk = std::min(size_, cap - head_);
        
        std::copy(buffer_.begin() + head_, buffer_.begin() + head_ + first_chunk, new_buf.begin());
        
        if (size_ > first_chunk) {
            std::copy(buffer_.begin(), buffer_.begin() + (size_ - first_chunk), new_buf.begin() + first_chunk);
        }
        
        buffer_ = std::move(new_buf);
        head_ = 0;
        tail_ = size_;
    }

    std::vector<uint8_t> buffer_;
    size_t head_;
    size_t tail_;
    size_t size_;
    size_t max_capacity_;
};

}
}