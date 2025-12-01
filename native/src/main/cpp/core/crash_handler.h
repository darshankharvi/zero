#pragma once

#include <string>

namespace zero {
namespace core {

class CrashHandler {
public:
    static void init(const std::string& log_dir);
};

}
}
