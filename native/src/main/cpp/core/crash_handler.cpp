#include "crash_handler.h"
#include <android/log.h>
#include <signal.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <string.h>
#include <stdio.h>

#define LOG_TAG "ZeroCrash"
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

namespace zero {
namespace core {

static char g_log_path[256] = {0};

// Signal safe integer to string
void i2a(int num, char* buf) {
    if (num == 0) {
        buf[0] = '0'; buf[1] = '\0';
        return;
    }
    int i = 0;
    if (num < 0) {
        buf[i++] = '-';
        num = -num;
    }
    int start = i;
    while (num > 0) {
        buf[i++] = (num % 10) + '0';
        num /= 10;
    }
    buf[i] = '\0';
    // Reverse
    for (int j = 0; j < (i - start) / 2; ++j) {
        char temp = buf[start + j];
        buf[start + j] = buf[i - 1 - j];
        buf[i - 1 - j] = temp;
    }
}

void signal_handler(int sig, siginfo_t* info, void* context) {
    // Avoid LOGE if possible, or hope __android_log_print is safe-ish (it's often used but strictly not async-safe)
    // Better to write to file directly.
    
    if (g_log_path[0] != 0) {
        int fd = open(g_log_path, O_WRONLY | O_CREAT | O_APPEND, 0600);
        if (fd >= 0) {
            const char* msg = "Native Crash Detected! Signal: ";
            write(fd, msg, strlen(msg));
            
            char buf[16];
            i2a(sig, buf);
            write(fd, buf, strlen(buf));
            
            const char* nl = "\n";
            write(fd, nl, 1);
            
            close(fd);
        }
    }
    
    // Default handler
    signal(sig, SIG_DFL);
    raise(sig);
}

void CrashHandler::init(const std::string& log_dir) {
    if (log_dir.length() < sizeof(g_log_path) - 20) {
        snprintf(g_log_path, sizeof(g_log_path), "%s/native_crash.log", log_dir.c_str());
    }
    
    struct sigaction act;
    memset(&act, 0, sizeof(act));
    act.sa_sigaction = signal_handler;
    act.sa_flags = SA_SIGINFO;

    sigaction(SIGSEGV, &act, nullptr);
    sigaction(SIGABRT, &act, nullptr);
    sigaction(SIGFPE, &act, nullptr);
}

}
}
