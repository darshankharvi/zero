#include "mmap_logger.h"
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <android/log.h>

namespace zero {
namespace core {

static MMapLogger* g_instance = nullptr;

MMapLogger* MMapLogger::instance() {
    if (!g_instance) g_instance = new MMapLogger();
    return g_instance;
}

void MMapLogger::init(const std::string& path, size_t size) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (fd_ != -1) return;

    fd_ = open(path.c_str(), O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (fd_ < 0) {
        __android_log_print(ANDROID_LOG_ERROR, "MMapLogger", "Failed to open log file");
        return;
    }

    if (ftruncate(fd_, size) < 0) {
        __android_log_print(ANDROID_LOG_ERROR, "MMapLogger", "Failed to truncate log file");
        close(fd_);
        fd_ = -1;
        return;
    }

    addr_ = (char*)mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd_, 0);
    if (addr_ == MAP_FAILED) {
        __android_log_print(ANDROID_LOG_ERROR, "MMapLogger", "Failed to mmap log file");
        close(fd_);
        fd_ = -1;
        addr_ = nullptr;
        return;
    }

    size_ = size;
    offset_ = 0;
}

void MMapLogger::log(const char* fmt, ...) {
    if (!addr_) return;

    char buffer[1024];
    va_list args;
    va_start(args, fmt);
    int len = vsnprintf(buffer, sizeof(buffer), fmt, args);
    va_end(args);

    if (len < 0) return;

    // Add newline if missing
    if (len < sizeof(buffer) - 1 && buffer[len - 1] != '\n') {
        buffer[len++] = '\n';
        buffer[len] = 0;
    }

    size_t current = offset_.fetch_add(len);
    if (current + len > size_) {
        // Wrap around or stop (ring buffer style possible, but simple stop for now)
        // To implement ring buffer, we need more logic.
        // For "crash resilience", stopping is safer than corrupting.
        // Or we can unmap and remap.
        return;
    }

    memcpy(addr_ + current, buffer, len);
    // Sync periodically or rely on the OS.
}

void MMapLogger::close_log() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (addr_ && addr_ != MAP_FAILED) {
        munmap(addr_, size_);
    }
    if (fd_ != -1) {
        close(fd_);
    }
    addr_ = nullptr;
    fd_ = -1;
}

} // namespace core
} // namespace zero
