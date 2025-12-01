#include <cstdint>
#include <vector>
#include <map>
#include <android/log.h>
#include <algorithm>

#define LOG_TAG "ZeroTcpReasm"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)

namespace zero {
namespace tcp {

class TcpReassembler {
public:
    TcpReassembler() : next_seq_(0) {}

    // Resets the reassembler for a new connection state
    void init(uint32_t start_seq) {
        next_seq_ = start_seq;
        buffered_segments_.clear();
    }

    // Adds a segment to the reassembler.
    // Returns true if the segment was added or processed, false if it's a duplicate or invalid.
    bool add_segment(uint32_t seq, const std::vector<uint8_t>& data) {
        if (data.empty()) return true; // ACK only or empty

        // Handle wrap-around logic if needed, for now simplified uint32 check
        if (seq < next_seq_) {
            // Check if it's completely before (duplicate) or overlaps
            if (seq + data.size() <= next_seq_) {
                return true; // Duplicate/old
            }
            // Overlap not handled in this simple version
        }

        buffered_segments_[seq] = data;
        return true;
    }

    // Retrieves available contiguous data.
    // returns a vector of bytes that are now ready to be read in order.
    std::vector<uint8_t> get_reassembled_data() {
        std::vector<uint8_t> result;
        
        auto it = buffered_segments_.begin();
        while (it != buffered_segments_.end()) {
            uint32_t seq = it->first;
            const auto& data = it->second;

            if (seq == next_seq_) {
                result.insert(result.end(), data.begin(), data.end());
                next_seq_ += data.size();
                it = buffered_segments_.erase(it);
            } else if (seq < next_seq_) {
                // Should have been handled in add, but simple cleanup
                it = buffered_segments_.erase(it);
            } else {
                // Gap found
                break;
            }
        }
        return result;
    }

private:
    uint32_t next_seq_;
    std::map<uint32_t, std::vector<uint8_t>> buffered_segments_;
};

}
}