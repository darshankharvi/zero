#include "tun_io.h"
#include <stdexcept>
#include <errno.h>
#include <android/log.h>
#include <string.h> // For strerror

#define LOG_TAG "ZeroTunIO"
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

namespace zero {
namespace tun {

#include <sys/socket.h> // for setsockopt

// ...

TunIO::TunIO(int fd) : fd_(fd) {
    if (fd_ < 0) {
        throw std::invalid_argument("Invalid TUN file descriptor");
    }

    int flags = fcntl(fd_, F_GETFL, 0);
    if (flags == -1) {
        LOGE("fcntl F_GETFL failed: %s", strerror(errno));
    } else {
        if (fcntl(fd_, F_SETFL, flags | O_NONBLOCK) == -1) {
            LOGE("fcntl F_SETFL O_NONBLOCK failed: %s", strerror(errno));
        }
    }
    
    // Advanced Optimization: Increase Buffer Sizes
    // Note: TUN devices might not support standard SO_RCVBUF/SNDBUF in all kernels via socket API if it's a char dev,
    // but in Android VpnService, fd is a file descriptor to a TUN interface.
    // Often these ops are for sockets. For TUN fd, we rely on the kernel TUN queue.
    // However, we CAN set this on the UPSTREAM sockets we create later. 
    // But let's try to set it here just in case it's treated as a socket buffer in some implementations, 
    // or just leave it for the TCP/UDP sockets.
}

TunIO::~TunIO() {
    // Do not close fd_ here; managed by VpnService
}

int TunIO::read_packet(uint8_t* buffer, int buffer_size) {
    ssize_t bytes_read = read(fd_, buffer, buffer_size);
    if (bytes_read < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return 0;
        }
        LOGE("read failed: %s", strerror(errno));
        return -1;
    }
    return static_cast<int>(bytes_read);
}

int TunIO::read_packets(uint8_t** buffers, int* lengths, int max_packets, int buffer_size) {
    int count = 0;
    while (count < max_packets) {
        ssize_t bytes_read = read(fd_, buffers[count], buffer_size);
        if (bytes_read < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            }
            if (count == 0) {
                LOGE("read failed: %s", strerror(errno));
                return -1;
            }
            break;
        }
        lengths[count] = static_cast<int>(bytes_read);
        count++;
    }
    return count;
}

int TunIO::write_packet(const uint8_t* buffer, int length) {
    ssize_t bytes_written = write(fd_, buffer, length);
    if (bytes_written < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return 0;
        }
        LOGE("write failed: %s", strerror(errno));
        return -1;
    }
    return static_cast<int>(bytes_written);
}

} // namespace tun
} // namespace zero
