#include "garbage_collector.h"

namespace zero {
namespace core {

static GarbageCollector* g_instance = nullptr;

GarbageCollector* GarbageCollector::instance() {
    if (!g_instance) {
        g_instance = new GarbageCollector();
    }
    return g_instance;
}

void GarbageCollector::schedule_delete(std::function<void()> deleter) {
    std::lock_guard<std::mutex> lock(mutex_);
    pending_deletions_.push_back(deleter);
}

void GarbageCollector::cleanup() {
    std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& deleter : pending_deletions_) {
        deleter();
    }
    pending_deletions_.clear();
}

}
}
