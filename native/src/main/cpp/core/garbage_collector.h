#pragma once

#include <vector>
#include <mutex>
#include <functional>

namespace zero {
namespace core {

class GarbageCollector {
public:
    static GarbageCollector* instance();

    void schedule_delete(std::function<void()> deleter);
    void cleanup();

private:
    std::vector<std::function<void()>> pending_deletions_;
    std::mutex mutex_;
};

}
}
