#pragma once

#include <cstdint>
#include <cstddef>

namespace zero {
namespace core {

void process_packet(const uint8_t* packet, size_t len);
uint16_t checksum(const void* data, size_t len);

}
}
