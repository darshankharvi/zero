#pragma once

#include <unistd.h>
#include <fcntl.h>
#include <vector>
#include <cstdint>

namespace zero {
namespace tun {

class TunIO {
public:
    explicit TunIO(int fd);
    ~TunIO();

    int read_packet(uint8_t* buffer, int buffer_size);
    int write_packet(const uint8_t* buffer, int length);
    int get_fd() const { return fd_; }

private:
    int fd_;
};

} // namespace tun
} // namespace zero
