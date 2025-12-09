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
    // Reads multiple packets until max_packets is reached or no more data (EAGAIN)
    // Returns number of packets read.
    // buffers must be an array of pointers to buffers, each at least BUFFER_SIZE
    // lengths is an output array to store the length of each packet
    int read_packets(uint8_t** buffers, int* lengths, int max_packets, int buffer_size);
    int write_packet(const uint8_t* buffer, int length);
    int get_fd() const { return fd_; }

private:
    int fd_;
};

} // namespace tun
} // namespace zero
