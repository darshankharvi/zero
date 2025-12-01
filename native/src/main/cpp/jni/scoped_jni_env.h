#pragma once

#include <jni.h>
#include <functional>
#include <string>

namespace zero {
namespace jni {

// Helper to manage JNIEnv attachment for background threads
class ScopedJniEnv {
public:
    ScopedJniEnv(JavaVM* vm) : vm_(vm), env_(nullptr), attached_(false) {
        int status = vm_->GetEnv((void**)&env_, JNI_VERSION_1_6);
        if (status == JNI_EDETACHED) {
            if (vm_->AttachCurrentThread(&env_, nullptr) == 0) {
                attached_ = true;
            }
        }
    }

    ~ScopedJniEnv() {
        if (attached_) {
            vm_->DetachCurrentThread();
        }
    }

    JNIEnv* get() const { return env_; }

private:
    JavaVM* vm_;
    JNIEnv* env_;
    bool attached_;
};

}
}
