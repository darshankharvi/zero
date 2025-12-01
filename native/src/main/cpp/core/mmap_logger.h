#pragma once

#include <string>
#include <mutex>
#include <atomic>

namespace zero {
namespace core {

class MMapLogger {
public:
    static MMapLogger* instance();
    void init(const std::string& path, size_t size);
    void log(const char* fmt, ...);
    void close_log();

private:
    MMapLogger() : fd_(-1), addr_(nullptr), size_(0), offset_(0) {}
    
    int fd_;
    char* addr_;
    size_t size_;
    std::atomic<size_t> offset_;
    std::mutex mutex_;
};

}
}
