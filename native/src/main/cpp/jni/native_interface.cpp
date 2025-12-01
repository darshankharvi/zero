#include <jni.h>
#include <string>
#include <android/log.h>
#include <thread>
#include "../tun/tun_io.h"
#include "../core/epoll_loop.h"
#include "../core/policy_manager.h"
#include "../core/crash_handler.h"
#include "../tcp/user_tcp.h"
#include "../tcp/user_tcp_v6.h"
#include "../udp/user_udp.h"
#include "../udp/user_udp_v6.h"
#include "vpn_protector.h"
#include "scoped_jni_env.h"

#define LOG_TAG "ZeroNative"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

JavaVM* gJavaVM = nullptr;
std::thread* g_vpn_thread = nullptr;
jobject g_vpn_controller_instance = nullptr;
jmethodID g_protect_mid = nullptr;
jmethodID g_get_uid_mid = nullptr;

// Telemetry Cache
jclass g_telemetry_class = nullptr;
jmethodID g_inc_rx_mid = nullptr;
jmethodID g_inc_tx_mid = nullptr;

// VpnController Cache
jmethodID g_log_conn_mid = nullptr;

extern "C" jint JNI_OnLoad(JavaVM* vm, void* reserved) {
    gJavaVM = vm;
    LOGI("JNI_OnLoad: JavaVM cached");
    return JNI_VERSION_1_6;
}

extern "C" JNIEXPORT void JNICALL
Java_com_example_zero_network_VpnController_nativeInit(
        JNIEnv* env,
        jobject clazz_or_instance, // Kotlin object functions are often static
        jstring logDir) {
    
    const char* path = env->GetStringUTFChars(logDir, nullptr);
    zero::core::CrashHandler::init(path);
    env->ReleaseStringUTFChars(logDir, path);

    // Cache VpnController.INSTANCE and protect method
    jclass clazz = env->FindClass("com/example/zero/network/VpnController");
    if (clazz) {
        jfieldID fidInstance = env->GetStaticFieldID(clazz, "INSTANCE", "Lcom/example/zero/network/VpnController;");
        if (fidInstance) {
            jobject singleton = env->GetStaticObjectField(clazz, fidInstance);
            if (g_vpn_controller_instance) {
                env->DeleteGlobalRef(g_vpn_controller_instance);
            }
            g_vpn_controller_instance = env->NewGlobalRef(singleton);
            g_protect_mid = env->GetMethodID(clazz, "protect", "(I)Z");
            g_get_uid_mid = env->GetMethodID(clazz, "getConnectionOwnerUid", "(ILjava/lang/String;ILjava/lang/String;I)I");
            g_log_conn_mid = env->GetMethodID(clazz, "logConnection", "(JILjava/lang/String;Ljava/lang/String;IJJZ)V");
            LOGI("VpnController instance, protect, getUid, and logConnection methods cached");
        } else {
             LOGE("Failed to find VpnController.INSTANCE");
        }
    }

    // Cache TelemetryManager
    jclass telClass = env->FindClass("com/example/zero/util/TelemetryManager");
    if (telClass) {
        g_telemetry_class = (jclass)env->NewGlobalRef(telClass);
        g_inc_rx_mid = env->GetMethodID(telClass, "incrementBytesRx", "(J)V");
        g_inc_tx_mid = env->GetMethodID(telClass, "incrementBytesTx", "(J)V");
        LOGI("TelemetryManager methods cached");
    } else {
        LOGE("Failed to find TelemetryManager class");
    }
}

extern "C" JNIEXPORT jint JNICALL
Java_com_example_zero_network_ZeroDefVpnService_nativeInitTun(
        JNIEnv* env,
        jobject instance,
        jint fd) {
    LOGI("nativeInitTun called with FD: %d", fd);
    
    if (fd < 0) {
        LOGE("Invalid File Descriptor");
        return -1;
    }

    auto loop = zero::core::EpollLoop::instance();
    loop->setTunFd(fd);

    if (g_vpn_thread) {
        LOGE("VPN thread already running?");
        return -1;
    }

    g_vpn_thread = new std::thread([loop]() {
        loop->run();
    });
    g_vpn_thread->detach();

    return 0;
}

extern "C" JNIEXPORT void JNICALL
Java_com_example_zero_network_ZeroDefVpnService_nativeStop(
        JNIEnv* env,
        jobject instance) {
    LOGI("nativeStop called");
    zero::core::EpollLoop::instance()->stop();
    
    if (g_vpn_thread) {
        // In detach mode, we can't join easily unless we kept the thread object logic differently
        // But EpollLoop::stop() breaks the loop. The thread will exit.
        // We should set g_vpn_thread to nullptr.
        // Ideally we join if possible, but if detached we can't.
        // Leak the thread object (std::thread) but execution stops.
        g_vpn_thread = nullptr; 
    }
}

extern "C" JNIEXPORT void JNICALL
Java_com_example_zero_network_VpnController_nativeSetAnalyzeAll(
        JNIEnv* env,
        jobject instance,
        jboolean analyze) {
    zero::core::PolicyManager::instance()->set_analyze_all(analyze);
}

extern "C" JNIEXPORT void JNICALL
Java_com_example_zero_network_VpnController_nativeSetPassthroughSensitive(
        JNIEnv* env,
        jobject instance,
        jboolean passthrough) {
    zero::core::PolicyManager::instance()->set_passthrough_sensitive(passthrough);
}

extern "C" JNIEXPORT void JNICALL
Java_com_example_zero_network_VpnController_nativeSetDoHHandling(
        JNIEnv* env,
        jobject instance,
        jint handling) {
    zero::core::DoHHandling h = static_cast<zero::core::DoHHandling>(handling);
    zero::core::PolicyManager::instance()->set_doh_handling(h);
}

extern "C" JNIEXPORT void JNICALL
Java_com_example_zero_network_VpnController_nativeAddExcludedApp(
        JNIEnv* env,
        jobject instance,
        jint uid) {
    zero::core::PolicyManager::instance()->add_excluded_app(uid);
}

extern "C" JNIEXPORT void JNICALL
Java_com_example_zero_network_VpnController_nativeRemoveExcludedApp(
        JNIEnv* env,
        jobject instance,
        jint uid) {
    zero::core::PolicyManager::instance()->remove_excluded_app(uid);
}

extern "C" JNIEXPORT void JNICALL
Java_com_example_zero_network_VpnController_nativeAddRule(
        JNIEnv* env,
        jobject instance,
        jint type,
        jstring value,
        jint action) {
    const char* val = env->GetStringUTFChars(value, nullptr);
    zero::core::PolicyManager::instance()->add_rule(
        static_cast<zero::core::RuleType>(type),
        val,
        static_cast<zero::core::Action>(action)
    );
    env->ReleaseStringUTFChars(value, val);
}

extern "C" JNIEXPORT void JNICALL
Java_com_example_zero_network_VpnController_nativeClearRules(
        JNIEnv* env,
        jobject instance) {
    zero::core::PolicyManager::instance()->clear_rules();
}

extern "C" JNIEXPORT void JNICALL
Java_com_example_zero_network_VpnController_nativeLoadBlocklist(
        JNIEnv* env,
        jobject instance,
        jstring path) {
    const char* p = env->GetStringUTFChars(path, nullptr);
    zero::core::PolicyManager::instance()->load_blocklist(p);
    env->ReleaseStringUTFChars(path, p);
}

extern "C" JNIEXPORT void JNICALL
Java_com_example_zero_network_VpnController_nativeNetworkChanged(
        JNIEnv* env,
        jobject instance) {
    LOGI("Network Change Detected. Resetting connections.");
    zero::tcp::TcpConnectionManager::instance()->reset_all_connections();
    zero::tcp::TcpConnectionManagerV6::instance()->reset_all_connections();
    zero::udp::UdpConnectionManager::instance()->reset_all_connections();
    zero::udp::UdpConnectionManagerV6::instance()->reset_all_connections();
}

namespace zero {
namespace jni {

JavaVM* get_jvm() {
    return gJavaVM;
}

bool protect_socket(int fd) {
    if (!gJavaVM || !g_vpn_controller_instance || !g_protect_mid) {
        LOGE("protect_socket: JNI not initialized");
        return false;
    }

    zero::jni::ScopedJniEnv env(gJavaVM);
    if (!env.get()) return false;

    jboolean res = env.get()->CallBooleanMethod(g_vpn_controller_instance, g_protect_mid, fd);
    return res;
}

int resolve_uid(int protocol, const char* src_ip, int src_port, const char* dst_ip, int dst_port) {
    if (!gJavaVM || !g_vpn_controller_instance || !g_get_uid_mid) return -1;

    zero::jni::ScopedJniEnv env(gJavaVM);
    if (!env.get()) return -1;

    jstring jSrcIp = env.get()->NewStringUTF(src_ip);
    jstring jDstIp = env.get()->NewStringUTF(dst_ip);

    jint uid = env.get()->CallIntMethod(g_vpn_controller_instance, g_get_uid_mid, protocol, jSrcIp, src_port, jDstIp, dst_port);

    env.get()->DeleteLocalRef(jSrcIp);
    env.get()->DeleteLocalRef(jDstIp);
    return uid;
}

void update_telemetry(uint64_t rx, uint64_t tx) {
    if (!gJavaVM || !g_telemetry_class) return;
    
    zero::jni::ScopedJniEnv env(gJavaVM);
    if (!env.get()) return;
    
    jfieldID fidInstance = env.get()->GetStaticFieldID(g_telemetry_class, "INSTANCE", "Lcom/example/zero/util/TelemetryManager;");
    if (!fidInstance) return;
    
    jobject instance = env.get()->GetStaticObjectField(g_telemetry_class, fidInstance);
    if (!instance) return;

    if (rx > 0 && g_inc_rx_mid) {
        env.get()->CallVoidMethod(instance, g_inc_rx_mid, (jlong)rx);
    }
    if (tx > 0 && g_inc_tx_mid) {
        env.get()->CallVoidMethod(instance, g_inc_tx_mid, (jlong)tx);
    }
    
    env.get()->DeleteLocalRef(instance);
}

void log_connection(long timestamp, int uid, const char* ip, const char* protocol, int port, long sent, long received, bool blocked) {
    if (!gJavaVM || !g_vpn_controller_instance || !g_log_conn_mid) return;

    zero::jni::ScopedJniEnv env(gJavaVM);
    if (!env.get()) return;

    jstring jIp = env.get()->NewStringUTF(ip);
    jstring jProto = env.get()->NewStringUTF(protocol);

    env.get()->CallVoidMethod(g_vpn_controller_instance, g_log_conn_mid, (jlong)timestamp, (jint)uid, jIp, jProto, (jint)port, (jlong)sent, (jlong)received, (jboolean)blocked);

    env.get()->DeleteLocalRef(jIp);
    env.get()->DeleteLocalRef(jProto);
}

}
}

// Helper to call Java callback
void report_threat(int uid, const char* type, const char* details, int severity) {
    if (!gJavaVM || !g_vpn_controller_instance) return;

    zero::jni::ScopedJniEnv env(gJavaVM);
    if (!env.get()) return;
    
    // We can reuse the cached instance
    jclass clazz = env.get()->GetObjectClass(g_vpn_controller_instance);
    jmethodID mid = env.get()->GetMethodID(clazz, "onThreatDetected", "(ILjava/lang/String;Ljava/lang/String;I)V");
    if (!mid) return;

    jstring jType = env.get()->NewStringUTF(type);
    jstring jDetails = env.get()->NewStringUTF(details);

    env.get()->CallVoidMethod(g_vpn_controller_instance, mid, uid, jType, jDetails, severity);
    
    env.get()->DeleteLocalRef(jType);
    env.get()->DeleteLocalRef(jDetails);
}
