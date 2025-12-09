# ZeroDef Phase 1 Implementation Plan
## Real-Time Monitoring Without Root (Layer-3 TUN-Mode VPN)

---

## Executive Summary

Phase 1 builds a **non-root, always-on network surveillance agent** for Android that:
- Uses Android `VpnService` (TUN mode) to intercept all device IP traffic
- Implements lightweight L3 inspection: IP/TCP/UDP headers, DNS, TLS metadata, HTTP headers
- Extracts behavioral features for zero-click/phishing detection via Rust analysis
- Streams alerts to local database and optional remote backend
- Provides user transparency with risk scoring and consent management

**Technology Stack:**
- **Kotlin/Java**: VpnService, UI, storage, local database (Room)
- **C++17/NDK**: Packet capture, TUN I/O, IP/TCP/UDP parsing, flow reassembly
- **Rust**: DPI analysis (DNS, TLS, HTTP), anomaly feature computation, rule matching
- **JNI/FFI**: Kotlin ↔ C++ ↔ Rust bridging

**Deliverables**: Standalone APK with real-time flow capture, metadata extraction, risk scoring, local storage, user alerts.

---

## Part 1: Architecture Overview

### 1.1 High-Level Data Flow

```
┌──────────────────────────────────────────────────────────────────┐
│                    Device Network Stack                         │
│  Apps send packets to OS kernel → Android VPN layer intercepts  │
└────────────────────────┬─────────────────────────────────────────┘
                         │
                         ▼ (raw IP packets via TUN FD)
┌────────────────────────────────────────────────────────────────┐
│              Kotlin/Java Layer (VpnService)                    │
│  • Android.net.VpnService management                           │
│  • TUN interface setup (10.0.0.2/32)                           │
│  • Thread pool + coroutines for C++ callbacks                  │
│  • Per-app attribution (UID → package name)                    │
└────────────────────────┬───────────────────────────────────────┘
                         │
        ┌────────────────┼────────────────┐
        ▼                ▼                ▼
    ┌─────────────┐ ┌──────────┐ ┌───────────────┐
    │   C++ Packet│ │   TUN    │ │   Epoll/NIO  │
    │  Processor  │ │   Read   │ │   Loop       │
    │   (NDK)     │ │  Write   │ │ (event-driven)
    └─────────────┘ └──────────┘ └───────────────┘
        │
        │ (parsed flows + early payloads)
        ▼
┌──────────────────────────────────────────────────────────────────┐
│         Rust Analysis Engine (FFI via JNI)                      │
│  • DNS parser (QNAMEs, response codes, second-level domain)     │
│  • TLS parser (ClientHello → SNI, version, ciphers, JA3)        │
│  • HTTP parser (method, host, path, user-agent, referer)        │
│  • DPI ruleset matcher (C2 domains, ASNs, signature patterns)    │
│  • Feature vector computation for ML                            │
│  • Risk scoring based on metadata + rules                       │
└────────────────┬──────────────────────────────────────────────────┘
                 │
        ┌────────┴────────┬──────────────┐
        ▼                 ▼              ▼
    ┌────────┐      ┌───────────┐  ┌─────────────┐
    │ Local  │      │   Alert   │  │    User     │
    │Database│      │    Queue  │  │  Notification
    │(Room)  │      │ (in-memory)   │    Service  │
    └────────┘      └───────────┘  └─────────────┘
        │                 │              │
        └─────────────────┴──────────────┘
                         │
                         ▼
              ┌──────────────────────┐
              │  Monitoring Dashboard │
              │      Activity         │
              │  (real-time UI)       │
              └──────────────────────┘
```

### 1.2 Component Responsibilities

| Component | Language | Responsibility |
|-----------|----------|-----------------|
| **VpnService** | Kotlin | Establish TUN interface, request permissions, lifecycle |
| **PacketReader** | C++17 | Read IP packets from TUN, handle socket I/O |
| **PacketParser** | C++17 | Parse IP/TCP/UDP/IPv6, compute checksums, reassemble flows |
| **FlowTracker** | C++17 | Maintain 5-tuple state, track connection metadata |
| **DPIEngine** | Rust | Extract DNS/TLS/HTTP, compute features, apply rules |
| **RiskScorer** | Rust | Combine rule hits + ML features → threat score |
| **FlowDatabase** | Kotlin (Room) | Persist flows, queries, and alerting history |
| **MonitoringUI** | Kotlin | Live dashboard, per-app risk bar, alerts |

---

## Part 2: Detailed Implementation Plan

### Phase 1A: Kotlin/Java VpnService Layer (Weeks 1-2)

#### 2A.1 Core VpnService Implementation

**File: `com/example/zerodef/ZeroDefVpnService.kt`**

```kotlin
// Responsibilities:
// 1. Establish TUN interface via VpnService.Builder
// 2. Set up parallel C++ reader/writer threads
// 3. Handle VPN lifecycle and network state changes
// 4. Bridge Java → C++ via JNI

class ZeroDefVpnService : VpnService() {

    private var vpnInterface: ParcelFileDescriptor? = null
    private var packetReader: PacketReader? = null
    private var nativeEngine: NativePacketEngine? = null
    
    companion object {
        private const val TAG = "ZeroDefVPN"
        const val ACTION_START = "com.example.zerodef.START_VPN"
        const val ACTION_STOP = "com.example.zerodef.STOP_VPN"
        
        init {
            System.loadLibrary("zerodef-native")
        }
    }

    override fun onCreate() {
        super.onCreate()
        Log.d(TAG, "Service created")
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_START -> startVpn()
            ACTION_STOP -> stopVpn()
        }
        return START_STICKY
    }

    private fun startVpn() {
        try {
            // 1. Request VPN permission and establish TUN interface
            val builder = Builder()
            builder.setSession("ZeroDef VPN")
            builder.addAddress("10.0.0.2", 32)
            builder.addAddress("fd00:1234::2", 128)
            builder.addDnsServer("8.8.8.8")
            builder.addDnsServer("2001:4860:4860::8888")
            builder.addRoute("0.0.0.0", 0)
            builder.addRoute("::", 0)
            builder.setMtu(1500)
            
            // Split tunneling: exclude system apps to prevent loops
            val excludeList = getSystemAppsToExclude()
            excludeList.forEach { pkg ->
                try {
                    builder.addDisallowedApplication(pkg)
                } catch (e: Exception) {
                    Log.w(TAG, "Could not exclude $pkg")
                }
            }
            
            vpnInterface = builder.establish()
                ?: throw Exception("Failed to establish VPN interface")
            
            // 2. Initialize native engine
            nativeEngine = NativePacketEngine(this)
            nativeEngine?.initialize(vpnInterface!!.fileDescriptor)
            
            // 3. Start packet reader thread
            packetReader = PacketReader(vpnInterface!!, nativeEngine!!)
            Thread(packetReader).start()
            
            // 4. Show foreground notification
            startForeground(1, createNotification())
            
            Log.d(TAG, "VPN started successfully")
            
        } catch (e: Exception) {
            Log.e(TAG, "Failed to start VPN", e)
            stopVpn()
        }
    }

    private fun stopVpn() {
        try {
            packetReader?.stop()
            nativeEngine?.shutdown()
            vpnInterface?.close()
            vpnInterface = null
            stopForeground(true)
        } catch (e: Exception) {
            Log.e(TAG, "Error stopping VPN", e)
        }
    }

    private fun getSystemAppsToExclude(): List<String> {
        return listOf(
            "com.android.systemui",
            "android.uid.system",
            "com.google.android.GoogleCamera"
        )
    }

    private fun createNotification(): Notification {
        val intent = Intent(this, MainActivity::class.java)
        val pendingIntent = PendingIntent.getActivity(
            this, 0, intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        
        return NotificationCompat.Builder(this, "vpn_channel")
            .setContentTitle("ZeroDef VPN")
            .setContentText("Monitoring network activity...")
            .setSmallIcon(R.drawable.ic_notification)
            .setContentIntent(pendingIntent)
            .setOngoing(true)
            .build()
    }

    override fun onDestroy() {
        super.onDestroy()
        stopVpn()
    }
}
```

#### 2A.2 Per-App Attribution & Permissions

**File: `com/example/zerodef/service/AppAttributor.kt`**

```kotlin
// Map UID → package name using ConnectivityManager/NetworkStatsManager
// Cache lookups for performance

class AppAttributor(private val context: Context) {
    
    private val packageManager = context.packageManager
    private val uidCache = mutableMapOf<Int, String>()
    
    fun getPackageNameForUid(uid: Int): String? {
        return uidCache.getOrPut(uid) {
            try {
                val packages = packageManager.getPackagesForUid(uid)
                packages?.firstOrNull()
            } catch (e: Exception) {
                null
            }
        }
    }
    
    fun getAppIcon(packageName: String): Drawable? {
        return try {
            packageManager.getApplicationIcon(packageName)
        } catch (e: Exception) {
            null
        }
    }
    
    fun getAppLabel(packageName: String): String {
        return try {
            val appInfo = packageManager.getApplicationInfo(packageName, 0)
            packageManager.getApplicationLabel(appInfo).toString()
        } catch (e: Exception) {
            packageName
        }
    }
}
```

#### 2A.3 Request/Handling VPN Permission Dialog

**File: `com/example/zerodef/ui/MainActivity.kt`**

```kotlin
class MainActivity : AppCompatActivity() {
    
    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            startVpn()
        }
    }
    
    private fun startVpn() {
        val intent = VpnService.prepare(this)
        if (intent != null) {
            vpnPermissionLauncher.launch(intent)
        } else {
            // Permission already granted
            val serviceIntent = Intent(this, ZeroDefVpnService::class.java)
            serviceIntent.action = ZeroDefVpnService.ACTION_START
            startForegroundService(serviceIntent)
        }
    }
}
```

---

### Phase 1B: C++ Packet Processing Layer (Weeks 2-4)

#### 2B.1 TUN Interface Management & Packet I/O

**File: `cpp/src/tun_interface.cpp`**

```cpp
#include <jni.h>
#include <android/log.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <net/if.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/ip6.h>
#include <cstring>
#include <queue>
#include <mutex>
#include <memory>

#define LOG_TAG "ZeroDef-C++"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

// Constants
constexpr size_t TUN_BUFFER_SIZE = 65536;
constexpr size_t MAX_PACKET_COUNT = 10000;
constexpr int EPOLL_TIMEOUT_MS = 100;

// Global engine instance
static std::unique_ptr<NativePacketEngine> g_engine;
static std::mutex g_engine_mutex;

// Packet structure
struct Packet {
    uint8_t buffer[TUN_BUFFER_SIZE];
    size_t length;
    uint64_t timestamp_us;
    int flow_id;  // hash of 5-tuple
};

struct Flow {
    uint32_t src_ip, dst_ip;
    uint16_t src_port, dst_port;
    uint8_t protocol;
    
    // Derived fields
    uint32_t bytes_up = 0, bytes_down = 0;
    uint32_t packets_up = 0, packets_down = 0;
    uint64_t first_seen_us = 0, last_seen_us = 0;
    
    // L7 metadata
    std::string dns_query;
    std::string tls_sni;
    std::string http_host;
    uint8_t tls_version = 0;
    std::vector<uint16_t> cipher_suites;
};

class NativePacketEngine {
private:
    int tun_fd = -1;
    int epoll_fd = -1;
    bool running = false;
    
    std::queue<std::shared_ptr<Packet>> packet_queue;
    std::mutex queue_mutex;
    
    // Flow tracking
    std::unordered_map<uint32_t, std::shared_ptr<Flow>> flows;
    std::mutex flow_mutex;
    
public:
    NativePacketEngine() {}
    ~NativePacketEngine() { shutdown(); }
    
    bool initialize(int tun_file_descriptor) {
        tun_fd = tun_file_descriptor;
        
        // Set non-blocking
        int flags = fcntl(tun_fd, F_GETFL);
        fcntl(tun_fd, F_SETFL, flags | O_NONBLOCK);
        
        // Create epoll
        epoll_fd = epoll_create1(EPOLL_CLOEXEC);
        if (epoll_fd < 0) {
            LOGE("Failed to create epoll: %s", strerror(errno));
            return false;
        }
        
        struct epoll_event ev;
        ev.events = EPOLLIN;
        ev.data.fd = tun_fd;
        
        if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, tun_fd, &ev) < 0) {
            LOGE("Failed to add TUN to epoll: %s", strerror(errno));
            close(epoll_fd);
            return false;
        }
        
        running = true;
        LOGI("TUN engine initialized (fd=%d, epoll_fd=%d)", tun_fd, epoll_fd);
        
        // Start packet reader thread
        std::thread reader_thread([this]() { this->read_loop(); });
        reader_thread.detach();
        
        return true;
    }
    
    void shutdown() {
        running = false;
        if (epoll_fd >= 0) {
            close(epoll_fd);
            epoll_fd = -1;
        }
        if (tun_fd >= 0) {
            close(tun_fd);
            tun_fd = -1;
        }
    }
    
private:
    void read_loop() {
        struct epoll_event events[64];
        
        while (running) {
            int nfds = epoll_wait(epoll_fd, events, 64, EPOLL_TIMEOUT_MS);
            
            if (nfds < 0) {
                LOGE("epoll_wait error: %s", strerror(errno));
                break;
            }
            
            for (int i = 0; i < nfds; i++) {
                if (events[i].data.fd == tun_fd && (events[i].events & EPOLLIN)) {
                    read_packets();
                }
            }
        }
        
        LOGI("Packet reader thread exiting");
    }
    
    void read_packets() {
        auto packet = std::make_shared<Packet>();
        ssize_t n = read(tun_fd, packet->buffer, TUN_BUFFER_SIZE);
        
        if (n < 0) {
            if (errno != EAGAIN && errno != EWOULDBLOCK) {
                LOGE("TUN read error: %s", strerror(errno));
            }
            return;
        }
        
        packet->length = n;
        packet->timestamp_us = get_timestamp_us();
        
        // Parse and track flow
        parse_packet(packet);
        
        // Queue for Rust analysis
        {
            std::lock_guard<std::mutex> lock(queue_mutex);
            packet_queue.push(packet);
        }
    }
    
    void parse_packet(std::shared_ptr<Packet> pkt) {
        if (pkt->length < 20) return;  // Min IP header
        
        uint8_t version = pkt->buffer[0] >> 4;
        uint32_t flow_id = compute_flow_hash(pkt->buffer, pkt->length, version);
        pkt->flow_id = flow_id;
        
        std::lock_guard<std::mutex> lock(flow_mutex);
        
        auto& flow = flows[flow_id];
        if (!flow) {
            flow = std::make_shared<Flow>();
            extract_5tuple(pkt->buffer, pkt->length, version, flow);
            flow->first_seen_us = pkt->timestamp_us;
        }
        
        flow->last_seen_us = pkt->timestamp_us;
        flow->packets_up++;
        flow->bytes_up += pkt->length;
    }
    
    uint32_t compute_flow_hash(uint8_t* buffer, size_t len, uint8_t version) {
        // Simple hash of 5-tuple
        uint32_t hash = 5381;
        
        if (version == 4) {
            struct iphdr* ip = (struct iphdr*)buffer;
            hash = ((hash << 5) + hash) ^ ip->saddr;
            hash = ((hash << 5) + hash) ^ ip->daddr;
            hash = ((hash << 5) + hash) ^ ip->protocol;
            
            if (ip->protocol == IPPROTO_TCP && len >= 20 + sizeof(struct tcphdr)) {
                struct tcphdr* tcp = (struct tcphdr*)(buffer + 20);
                hash = ((hash << 5) + hash) ^ tcp->source;
                hash = ((hash << 5) + hash) ^ tcp->dest;
            } else if (ip->protocol == IPPROTO_UDP && len >= 20 + sizeof(struct udphdr)) {
                struct udphdr* udp = (struct udphdr*)(buffer + 20);
                hash = ((hash << 5) + hash) ^ udp->source;
                hash = ((hash << 5) + hash) ^ udp->dest;
            }
        }
        
        return hash;
    }
    
    void extract_5tuple(uint8_t* buffer, size_t len, uint8_t version,
                        std::shared_ptr<Flow> flow) {
        if (version == 4) {
            struct iphdr* ip = (struct iphdr*)buffer;
            flow->src_ip = ip->saddr;
            flow->dst_ip = ip->daddr;
            flow->protocol = ip->protocol;
            
            if (ip->protocol == IPPROTO_TCP && len >= 20 + sizeof(struct tcphdr)) {
                struct tcphdr* tcp = (struct tcphdr*)(buffer + 20);
                flow->src_port = ntohs(tcp->source);
                flow->dst_port = ntohs(tcp->dest);
            } else if (ip->protocol == IPPROTO_UDP && len >= 20 + sizeof(struct udphdr)) {
                struct udphdr* udp = (struct udphdr*)(buffer + 20);
                flow->src_port = ntohs(udp->source);
                flow->dst_port = ntohs(udp->dest);
            }
        }
        // IPv6 handling similar...
    }
    
    static uint64_t get_timestamp_us() {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        return (uint64_t)ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
    }

public:
    // Called from Kotlin via JNI
    size_t get_packet_count() {
        std::lock_guard<std::mutex> lock(queue_mutex);
        return packet_queue.size();
    }
    
    std::shared_ptr<Packet> dequeue_packet() {
        std::lock_guard<std::mutex> lock(queue_mutex);
        if (packet_queue.empty()) return nullptr;
        auto pkt = packet_queue.front();
        packet_queue.pop();
        return pkt;
    }
};

// JNI Functions
extern "C" {

JNIEXPORT jlong JNICALL
Java_com_example_zerodef_jni_NativePacketEngine_nativeInitialize(
    JNIEnv* env, jobject thiz, jint tun_fd) {
    
    std::lock_guard<std::mutex> lock(g_engine_mutex);
    
    g_engine = std::make_unique<NativePacketEngine>();
    if (!g_engine->initialize(tun_fd)) {
        g_engine.reset();
        return 0;
    }
    
    return (jlong)g_engine.get();
}

JNIEXPORT void JNICALL
Java_com_example_zerodef_jni_NativePacketEngine_nativeShutdown(
    JNIEnv* env, jobject thiz, jlong engine_ptr) {
    
    std::lock_guard<std::mutex> lock(g_engine_mutex);
    if (engine_ptr != 0) {
        auto engine = (NativePacketEngine*)engine_ptr;
        engine->shutdown();
    }
    g_engine.reset();
}

JNIEXPORT jint JNICALL
Java_com_example_zerodef_jni_NativePacketEngine_nativeGetPacketCount(
    JNIEnv* env, jobject thiz, jlong engine_ptr) {
    
    if (engine_ptr == 0) return 0;
    return (jint)((NativePacketEngine*)engine_ptr)->get_packet_count();
}

}  // extern "C"
```

#### 2B.2 CMakeLists.txt for NDK Build

**File: `cpp/CMakeLists.txt`**

```cmake
cmake_minimum_required(VERSION 3.10)
project(zerodef-native)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Find dependencies
find_library(log-lib log)

# Define library
add_library(zerodef-native SHARED
    src/tun_interface.cpp
    src/packet_parser.cpp
    src/dns_parser.cpp
    src/tls_parser.cpp
    src/http_parser.cpp
)

# Include directories
target_include_directories(zerodef-native PRIVATE
    ${ANDROID_NDK}/sources/android/support/include
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

# Link libraries
target_link_libraries(zerodef-native
    ${log-lib}
)

# Add Rust library (if integrating via CXX or cbindgen)
# target_link_libraries(zerodef-native zerodef_analysis_rust)
```

---

### Phase 1C: Rust Analysis Engine (Weeks 3-5)

#### 2C.1 Rust Project Setup

**File: `Cargo.toml` (Rust subdirectory)**

```toml
[package]
name = "zerodef-analysis"
version = "0.1.0"
edition = "2021"

[dependencies]
# Networking & parsing
dns-parser = "0.9"
rustls = "0.21"
nom = "7"
regex = "1.10"

# Data structures
serde = { version = "1.0", features = ["derive"] }
serde_json = "1.0"
parking_lot = "0.12"
lru = "0.12"

# Performance
rayon = "1.7"
crossbeam-channel = "0.5"

# Android/JNI (if using jni crate)
jni = { version = "0.20", optional = true }

[lib]
crate-type = ["cdylib", "rlib"]

[features]
default = ["jni"]
```

#### 2C.2 DNS Parser & Feature Extractor

**File: `rust/src/dns_analyzer.rs`**

```rust
use std::net::Ipv4Addr;
use regex::Regex;
use lru::LruCache;
use parking_lot::Mutex;
use std::sync::Arc;

#[derive(Debug, Clone)]
pub struct DnsQuery {
    pub qname: String,
    pub qtype: u16,
    pub timestamp_us: u64,
}

#[derive(Debug, Clone)]
pub struct DnsResponse {
    pub qname: String,
    pub answer_ips: Vec<String>,
    pub rcode: u8,  // 0=no error, 3=nxdomain
}

pub struct DnsAnalyzer {
    known_domains: Arc<Mutex<LruCache<String, DomainRisk>>>,
    c2_domains_regex: Regex,
}

#[derive(Debug, Clone)]
pub struct DomainRisk {
    pub is_suspicious: bool,
    pub threat_score: f32,  // 0.0 - 1.0
    pub reason: String,
}

impl DnsAnalyzer {
    pub fn new() -> Self {
        let c2_regex = Regex::new(
            r"(.*\.)?dga_pattern|.*\.c2server|.*\.exfil"
        ).unwrap();
        
        Self {
            known_domains: Arc::new(Mutex::new(LruCache::new(std::num::NonZeroUsize::new(10000).unwrap()))),
            c2_domains_regex: c2_regex,
        }
    }
    
    /// Parse DNS query from wire format
    pub fn parse_dns_query(&self, data: &[u8]) -> Option<DnsQuery> {
        // Simple DNS parser: skip header, extract first QNAME
        if data.len() < 12 { return None; }
        
        let qname = extract_qname(&data[12..])?;
        let qtype = extract_qtype(&data[12..])?;
        
        Some(DnsQuery {
            qname,
            qtype,
            timestamp_us: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_micros() as u64,
        })
    }
    
    /// Classify domain risk
    pub fn analyze_domain(&self, domain: &str) -> DomainRisk {
        {
            let mut cache = self.known_domains.lock();
            if let Some(risk) = cache.get(domain) {
                return risk.clone();
            }
        }
        
        let risk = self.compute_domain_risk(domain);
        
        {
            let mut cache = self.known_domains.lock();
            cache.put(domain.to_string(), risk.clone());
        }
        
        risk
    }
    
    fn compute_domain_risk(&self, domain: &str) -> DomainRisk {
        let mut score = 0.0;
        let mut reasons = Vec::new();
        
        // Check C2 patterns
        if self.c2_domains_regex.is_match(domain) {
            score += 0.5;
            reasons.push("Matches C2 domain pattern".to_string());
        }
        
        // Check for DGA indicators (high entropy, unusual TLD, etc.)
        if is_likely_dga(domain) {
            score += 0.3;
            reasons.push("DGA-like domain name".to_string());
        }
        
        // Check for newly registered (would need external data)
        // if is_new_domain(domain) { score += 0.2; }
        
        // Check for typosquatting common domains
        if is_typosquatting_target(domain) {
            score += 0.2;
            reasons.push("Possible typosquatting".to_string());
        }
        
        DomainRisk {
            is_suspicious: score > 0.5,
            threat_score: score.min(1.0),
            reason: reasons.join("; "),
        }
    }
}

fn extract_qname(data: &[u8]) -> Option<String> {
    let mut qname = String::new();
    let mut i = 0;
    
    while i < data.len() && i < 255 {
        let len = data[i] as usize;
        if len == 0 { break; }
        if len & 0xc0 != 0 { break; }  // Pointer, skip for now
        
        i += 1;
        if i + len > data.len() { return None; }
        
        if !qname.is_empty() { qname.push('.'); }
        qname.push_str(&String::from_utf8_lossy(&data[i..i+len]));
        i += len;
    }
    
    Some(qname)
}

fn extract_qtype(data: &[u8]) -> Option<u16> {
    // Find QNAME end, then read QTYPE
    let mut i = 0;
    while i < data.len() && data[i] != 0 {
        if data[i] & 0xc0 != 0 { i += 2; break; }
        i += (data[i] as usize) + 1;
    }
    i += 1;  // Skip null
    
    if i + 2 <= data.len() {
        Some(u16::from_be_bytes([data[i], data[i+1]]))
    } else {
        None
    }
}

fn is_likely_dga(domain: &str) -> bool {
    // Simple heuristics: high entropy, many consonants, unusual patterns
    let parts: Vec<&str> = domain.split('.').collect();
    if let Some(subdomain) = parts.first() {
        if subdomain.len() > 20 {
            let vowels = subdomain.matches(|c| matches!(c, 'a'|'e'|'i'|'o'|'u')).count();
            if vowels as f32 / subdomain.len() as f32 < 0.2 {
                return true;  // Low vowel ratio → DGA-like
            }
        }
    }
    false
}

fn is_typosquatting_target(domain: &str) -> bool {
    let targets = ["google.com", "facebook.com", "apple.com", "microsoft.com"];
    targets.iter().any(|target| {
        let dist = levenshtein_distance(domain, target);
        dist <= 2 && dist > 0
    })
}

fn levenshtein_distance(a: &str, b: &str) -> usize {
    let mut matrix = vec![vec![0; b.len() + 1]; a.len() + 1];
    for (i, _) in a.chars().enumerate() {
        matrix[i+1][0] = i + 1;
    }
    for (j, _) in b.chars().enumerate() {
        matrix[0][j+1] = j + 1;
    }
    
    for (i, ca) in a.chars().enumerate() {
        for (j, cb) in b.chars().enumerate() {
            let cost = if ca == cb { 0 } else { 1 };
            matrix[i+1][j+1] = std::cmp::min(
                std::cmp::min(
                    matrix[i][j+1] + 1,
                    matrix[i+1][j] + 1
                ),
                matrix[i][j] + cost
            );
        }
    }
    
    matrix[a.len()][b.len()]
}
```

#### 2C.3 TLS Metadata Extraction

**File: `rust/src/tls_analyzer.rs`**

```rust
#[derive(Debug, Clone)]
pub struct TlsClientHello {
    pub sni: Option<String>,
    pub tls_version: u16,  // 0x0303 = TLS 1.2, 0x0304 = TLS 1.3
    pub cipher_suites: Vec<u16>,
    pub supported_groups: Vec<u16>,
    pub ec_formats: Vec<u8>,
    pub ja3_fingerprint: String,
}

pub struct TlsAnalyzer;

impl TlsAnalyzer {
    /// Parse TLS ClientHello (assumes record header already consumed)
    pub fn parse_client_hello(data: &[u8]) -> Option<TlsClientHello> {
        if data.len() < 43 { return None; }
        
        // Content Type (1) + Version (2) + Length (2) already consumed
        let mut offset = 0;
        
        // Handshake Type (1), Length (3)
        if data[offset] != 0x01 { return None; }  // Not ClientHello
        offset += 4;
        
        // TLS Version (2)
        let tls_version = u16::from_be_bytes([data[offset], data[offset+1]]);
        offset += 2;
        
        // Random (32)
        offset += 32;
        
        // Session ID Length (1)
        let session_id_len = data[offset] as usize;
        offset += 1 + session_id_len;
        
        // Cipher Suites Length (2)
        let cipher_len = u16::from_be_bytes([data[offset], data[offset+1]]) as usize;
        offset += 2;
        let mut cipher_suites = Vec::new();
        for i in (0..cipher_len).step_by(2) {
            cipher_suites.push(u16::from_be_bytes([data[offset+i], data[offset+i+1]]));
        }
        offset += cipher_len;
        
        // Compression Methods Length (1)
        let compress_len = data[offset] as usize;
        offset += 1 + compress_len;
        
        // Extensions Length (2)
        if offset + 2 > data.len() { return None; }
        let extensions_len = u16::from_be_bytes([data[offset], data[offset+1]]) as usize;
        offset += 2;
        
        let mut sni = None;
        let mut supported_groups = Vec::new();
        let mut ec_formats = Vec::new();
        
        let extensions_end = offset + extensions_len;
        while offset < extensions_end && offset + 4 <= data.len() {
            let ext_type = u16::from_be_bytes([data[offset], data[offset+1]]);
            let ext_len = u16::from_be_bytes([data[offset+2], data[offset+3]]) as usize;
            offset += 4;
            
            // SNI extension (type 0)
            if ext_type == 0 && ext_len > 5 {
                if let Some(name) = parse_sni(&data[offset..offset+ext_len]) {
                    sni = Some(name);
                }
            }
            // Supported Groups (type 10)
            else if ext_type == 10 && ext_len > 2 {
                let group_len = u16::from_be_bytes([data[offset], data[offset+1]]) as usize;
                for i in (0..group_len).step_by(2) {
                    if offset + 2 + i + 2 <= data.len() {
                        supported_groups.push(
                            u16::from_be_bytes([data[offset+2+i], data[offset+2+i+1]])
                        );
                    }
                }
            }
            // EC Point Formats (type 11)
            else if ext_type == 11 && ext_len > 1 {
                let fmt_len = data[offset] as usize;
                for i in 0..fmt_len {
                    if offset + 1 + i < data.len() {
                        ec_formats.push(data[offset+1+i]);
                    }
                }
            }
            
            offset += ext_len;
        }
        
        let ja3_fingerprint = compute_ja3(tls_version, &cipher_suites, &supported_groups, &ec_formats);
        
        Some(TlsClientHello {
            sni,
            tls_version,
            cipher_suites,
            supported_groups,
            ec_formats,
            ja3_fingerprint,
        })
    }
    
    pub fn is_weak_tls_version(version: u16) -> bool {
        version < 0x0303  // TLS 1.2
    }
}

fn parse_sni(data: &[u8]) -> Option<String> {
    // SNI list length (2 bytes) + server_name_type (1) + server_name length (2)
    if data.len() < 5 { return None; }
    let name_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    if 5 + name_len > data.len() { return None; }
    String::from_utf8(data[5..5+name_len].to_vec()).ok()
}

fn compute_ja3(version: u16, ciphers: &[u16], groups: &[u16], ec_fmts: &[u8]) -> String {
    // JA3 = SSLVersion,Accepted Ciphers,List of Extensions,Elliptic Curve Formats,Elliptic Curve Formats (EC)
    // For simplicity, hash the key fields
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    
    let mut hasher = DefaultHasher::new();
    version.hash(&mut hasher);
    ciphers.hash(&mut hasher);
    groups.hash(&mut hasher);
    ec_fmts.hash(&mut hasher);
    
    format!("{:x}", hasher.finish())
}
```

#### 2C.4 Risk Scoring Engine

**File: `rust/src/risk_scorer.rs`**

```rust
use serde::{Serialize, Deserialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowRiskScore {
    pub flow_id: u32,
    pub overall_score: f32,  // 0.0 - 1.0
    pub threat_level: ThreatLevel,
    pub indicators: Vec<String>,
    pub zero_click_likelihood: f32,
    pub phishing_likelihood: f32,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub enum ThreatLevel {
    None,
    Low,
    Medium,
    High,
    Critical,
}

pub struct RiskScorer {
    // Rule sets
    c2_ip_ranges: Vec<(u32, u32)>,  // CIDR ranges for known C2
    malicious_asns: Vec<u32>,
    phishing_domains: std::collections::HashSet<String>,
}

impl RiskScorer {
    pub fn new() -> Self {
        Self {
            c2_ip_ranges: vec![],
            malicious_asns: vec![],
            phishing_domains: Default::default(),
        }
    }
    
    pub fn score_flow(&self, flow: &FlowMetadata) -> FlowRiskScore {
        let mut score = 0.0;
        let mut indicators = Vec::new();
        let mut zero_click_score = 0.0;
        let mut phishing_score = 0.0;
        
        // Rule 1: Known C2 domains
        if let Some(ref domain) = flow.tls_sni.or(flow.http_host.as_ref()) {
            if self.phishing_domains.contains(domain) {
                score += 0.4;
                phishing_score += 0.5;
                indicators.push(format!("Known phishing domain: {}", domain));
            }
        }
        
        // Rule 2: Newly seen domain
        if flow.is_new_domain {
            score += 0.15;
            zero_click_score += 0.1;
            indicators.push("Newly seen domain".to_string());
        }
        
        // Rule 3: Unusual time for connection
        if is_unusual_time() {
            score += 0.1;
            zero_click_score += 0.15;
            indicators.push("Connection at unusual time (3-6 AM)".to_string());
        }
        
        // Rule 4: Large inbound payload to messaging app
        if flow.app_package.contains("whatsapp") || flow.app_package.contains("telegram") {
            if flow.bytes_down > 100_000 && flow.bytes_up < 1_000 {
                score += 0.3;
                zero_click_score += 0.4;
                indicators.push("Large unsolicited inbound to messaging app".to_string());
            }
        }
        
        // Rule 5: Rapid connection burst
        if flow.packet_rate_pps > 1000.0 {
            score += 0.15;
            zero_click_score += 0.2;
            indicators.push("High packet rate (potential payload delivery)".to_string());
        }
        
        // Rule 6: Weak TLS version
        if flow.tls_version > 0 && flow.tls_version < 0x0303 {
            score += 0.1;
            indicators.push("Weak TLS version detected".to_string());
        }
        
        // Rule 7: DGA-like domain
        if is_likely_dga_domain(&flow.tls_sni) {
            score += 0.25;
            zero_click_score += 0.3;
            indicators.push("DGA-like domain pattern".to_string());
        }
        
        let threat_level = match score {
            s if s < 0.2 => ThreatLevel::None,
            s if s < 0.4 => ThreatLevel::Low,
            s if s < 0.6 => ThreatLevel::Medium,
            s if s < 0.8 => ThreatLevel::High,
            _ => ThreatLevel::Critical,
        };
        
        FlowRiskScore {
            flow_id: flow.flow_id,
            overall_score: score.min(1.0),
            threat_level,
            indicators,
            zero_click_likelihood: zero_click_score.min(1.0),
            phishing_likelihood: phishing_score.min(1.0),
        }
    }
}

#[derive(Debug, Clone)]
pub struct FlowMetadata {
    pub flow_id: u32,
    pub app_package: String,
    pub src_ip: u32,
    pub dst_ip: u32,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: u8,
    pub bytes_up: u32,
    pub bytes_down: u32,
    pub packet_rate_pps: f32,
    pub tls_sni: Option<String>,
    pub tls_version: u16,
    pub http_host: Option<String>,
    pub is_new_domain: bool,
}

fn is_unusual_time() -> bool {
    let hour = chrono::Local::now().hour();
    hour >= 3 && hour <= 6
}

fn is_likely_dga_domain(domain: &Option<String>) -> bool {
    if let Some(d) = domain {
        let parts: Vec<&str> = d.split('.').collect();
        if let Some(label) = parts.first() {
            if label.len() > 15 {
                let vowels = label.matches(|c| matches!(c, 'a'|'e'|'i'|'o'|'u')).count();
                return vowels as f32 / label.len() as f32 < 0.25;
            }
        }
    }
    false
}
```

---

### Phase 1D: Local Storage & Database (Weeks 4-5)

#### 2D.1 Room Database Schema

**File: `com/example/zerodef/data/FlowEntity.kt`**

```kotlin
@Entity(tableName = "flows")
data class FlowEntity(
    @PrimaryKey
    val flowId: String,  // hash of 5-tuple
    val appPackage: String,
    val appName: String,
    val srcIp: String,
    val dstIp: String,
    val srcPort: Int,
    val dstPort: Int,
    val protocol: Int,  // 6=TCP, 17=UDP
    val bytesUp: Long,
    val bytesDown: Long,
    val packetsUp: Int,
    val packetsDown: Int,
    val firstSeenMs: Long,
    val lastSeenMs: Long,
    val tlsSni: String?,
    val tlsVersion: Int?,
    val httpHost: String?,
    val dnsQueries: String?,  // JSON array
    val riskScore: Float,
    val threatLevel: String,  // NONE, LOW, MEDIUM, HIGH, CRITICAL
    val indicators: String?  // JSON array
)

@Dao
interface FlowDao {
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertFlow(flow: FlowEntity)
    
    @Query("SELECT * FROM flows WHERE lastSeenMs > :since ORDER BY lastSeenMs DESC LIMIT :limit")
    suspend fun getRecentFlows(since: Long, limit: Int = 100): List<FlowEntity>
    
    @Query("SELECT * FROM flows WHERE threatLevel IN ('HIGH', 'CRITICAL') ORDER BY lastSeenMs DESC")
    suspend fun getHighRiskFlows(): List<FlowEntity>
    
    @Query("SELECT DISTINCT appPackage FROM flows")
    suspend fun getMonitoredApps(): List<String>
    
    @Query("DELETE FROM flows WHERE lastSeenMs < :before")
    suspend fun deleteOldFlows(before: Long)
}
```

#### 2D.2 Database Setup

**File: `com/example/zerodef/data/ZeroDefDatabase.kt`**

```kotlin
@Database(
    entities = [FlowEntity::class],
    version = 1,
    exportSchema = false
)
abstract class ZeroDefDatabase : RoomDatabase() {
    abstract fun flowDao(): FlowDao
    
    companion object {
        @Volatile
        private var instance: ZeroDefDatabase? = null
        
        fun getInstance(context: Context): ZeroDefDatabase {
            return instance ?: synchronized(this) {
                instance ?: Room.databaseBuilder(
                    context.applicationContext,
                    ZeroDefDatabase::class.java,
                    "zerodef_db"
                )
                    .fallbackToDestructiveMigration()
                    .build()
                    .also { instance = it }
            }
        }
    }
}
```

---

### Phase 1E: Alert & Notification Service (Weeks 5-6)

#### 2E.1 Alert Manager

**File: `com/example/zerodef/alert/AlertManager.kt`**

```kotlin
class AlertManager(private val context: Context, private val database: ZeroDefDatabase) {
    
    private val notificationManager =
        context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
    
    init {
        createNotificationChannels()
    }
    
    fun onHighRiskFlowDetected(flow: FlowEntity) {
        // Store to database
        GlobalScope.launch(Dispatchers.IO) {
            database.flowDao().insertFlow(flow)
        }
        
        // Show notification
        when (flow.threatLevel) {
            "CRITICAL" -> showCriticalAlert(flow)
            "HIGH" -> showHighAlert(flow)
            else -> {} // Low risk, no notification
        }
    }
    
    private fun showCriticalAlert(flow: FlowEntity) {
        val builder = NotificationCompat.Builder(context, "critical_alerts")
            .setSmallIcon(R.drawable.ic_alert_critical)
            .setContentTitle("🚨 Critical Threat Detected")
            .setContentText("App: ${flow.appName}, Host: ${flow.tlsSni ?: flow.dstIp}")
            .setPriority(NotificationCompat.PRIORITY_MAX)
            .setAutoCancel(true)
            .setVibrate(longArrayOf(0, 500, 200, 500))
        
        val intent = Intent(context, ThreatDetailsActivity::class.java)
        intent.putExtra("flowId", flow.flowId)
        val pendingIntent = PendingIntent.getActivity(
            context, flow.flowId.hashCode(), intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        builder.setContentIntent(pendingIntent)
        
        notificationManager.notify(flow.flowId.hashCode(), builder.build())
    }
    
    private fun createNotificationChannels() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val criticalChannel = NotificationChannel(
                "critical_alerts", "Critical Threats",
                NotificationManager.IMPORTANCE_MAX
            ).apply {
                enableVibration(true)
                setShowBadge(true)
            }
            
            val highChannel = NotificationChannel(
                "high_alerts", "High Risk Flows",
                NotificationManager.IMPORTANCE_HIGH
            )
            
            notificationManager.createNotificationChannel(criticalChannel)
            notificationManager.createNotificationChannel(highChannel)
        }
    }
}
```

---

### Phase 1F: Monitoring Dashboard UI (Weeks 6-7)

#### 2F.1 Real-Time Monitoring Activity

**File: `com/example/zerodef/ui/MonitoringDashboardActivity.kt`**

```kotlin
class MonitoringDashboardActivity : AppCompatActivity() {
    
    private lateinit var binding: ActivityMonitoringDashboardBinding
    private lateinit var database: ZeroDefDatabase
    private val viewModel: MonitoringViewModel by viewModels()
    
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMonitoringDashboardBinding.inflate(layoutInflater)
        setContentView(binding.root)
        
        database = ZeroDefDatabase.getInstance(this)
        
        // Observe recent flows
        viewModel.recentFlows.observe(this) { flows ->
            updateFlowList(flows)
        }
        
        // Observe threat level distribution
        viewModel.threatDistribution.observe(this) { distribution ->
            updateThreatChart(distribution)
        }
        
        // Live risk bar
        viewModel.overallRiskScore.observe(this) { score ->
            updateRiskBar(score)
        }
    }
    
    private fun updateFlowList(flows: List<FlowEntity>) {
        val adapter = FlowListAdapter(flows) { flow ->
            showFlowDetails(flow)
        }
        binding.recyclerViewFlows.adapter = adapter
    }
    
    private fun updateRiskBar(score: Float) {
        binding.riskProgressBar.progress = (score * 100).toInt()
        binding.riskLabel.text = when {
            score < 0.2 -> "🟢 Low Risk"
            score < 0.4 -> "🟡 Medium Risk"
            score < 0.6 -> "🟠 High Risk"
            else -> "🔴 Critical"
        }
    }
    
    private fun showFlowDetails(flow: FlowEntity) {
        val intent = Intent(this, ThreatDetailsActivity::class.java)
        intent.putExtra("flowId", flow.flowId)
        startActivity(intent)
    }
}

class MonitoringViewModel(application: Application) : AndroidViewModel(application) {
    private val database = ZeroDefDatabase.getInstance(application)
    
    val recentFlows: LiveData<List<FlowEntity>> =
        liveData(Dispatchers.IO) {
            while (true) {
                val flows = database.flowDao().getRecentFlows(
                    System.currentTimeMillis() - 3600000,  // Last hour
                    limit = 50
                )
                emit(flows)
                delay(2000)  // Refresh every 2 seconds
            }
        }
    
    val threatDistribution: LiveData<Map<String, Int>> =
        liveData(Dispatchers.IO) {
            while (true) {
                val flows = database.flowDao().getRecentFlows(
                    System.currentTimeMillis() - 3600000,
                    limit = 1000
                )
                val dist = flows.groupingBy { it.threatLevel }.eachCount()
                emit(dist)
                delay(5000)
            }
        }
    
    val overallRiskScore: LiveData<Float> =
        liveData(Dispatchers.IO) {
            while (true) {
                val flows = database.flowDao().getRecentFlows(
                    System.currentTimeMillis() - 600000,  // Last 10 min
                    limit = 500
                )
                val avgScore = if (flows.isNotEmpty()) {
                    flows.map { it.riskScore }.average().toFloat()
                } else {
                    0.0f
                }
                emit(avgScore)
                delay(3000)
            }
        }
}
```

---

## Part 3: Integration Points & Workflow

### 3.1 C++ ↔ Kotlin JNI Bridge

**File: `com/example/zerodef/jni/NativePacketEngine.kt`**

```kotlin
object NativePacketEngine {
    
    external fun nativeInitialize(tunFd: Int): Long
    external fun nativeShutdown(enginePtr: Long)
    external fun nativeGetPacketCount(enginePtr: Long): Int
    
    // Called periodically from Kotlin to drain the packet queue
    external fun nativeDequeuePacket(enginePtr: Long): ByteArray?
    
    companion object {
        init {
            System.loadLibrary("zerodef-native")
        }
    }
}

// Usage in ZeroDefVpnService
class PacketDrainThread(
    private val nativeEngine: Long,
    private val rustAnalyzer: RustAnalyzer
) : Runnable {
    override fun run() {
        while (true) {
            val packet = NativePacketEngine.nativeDequeuePacket(nativeEngine)
            if (packet != null) {
                // Pass to Rust analyzer
                rustAnalyzer.analyzePacket(packet)
            } else {
                Thread.sleep(10)  // Back off if no packets
            }
        }
    }
}
```

### 3.2 Kotlin ↔ Rust FFI

**File: `rust/src/jni.rs`**

```rust
use jni::JNIEnv;
use jni::objects::{JClass, JString, JByteArray};
use jni::sys::{jbyteArray, jfloat};

#[no_mangle]
pub extern "C" fn Java_com_example_zerodef_jni_RustAnalyzer_nativeAnalyzePacket(
    mut env: JNIEnv,
    _class: JClass,
    packet_data: jbyteArray,
) -> jfloat {
    let packet_bytes: Vec<u8> = env
        .convert_byte_array(packet_data)
        .unwrap_or_default();
    
    // Perform DPI analysis
    let risk_score = analyze_packet_internal(&packet_bytes);
    
    risk_score
}

#[no_mangle]
pub extern "C" fn Java_com_example_zerodef_jni_RustAnalyzer_nativeInitialize(
    env: JNIEnv,
    _class: JClass,
) {
    // Initialize Rust analyzer (load rule sets, etc.)
    initialize_analyzer();
}

fn analyze_packet_internal(packet: &[u8]) -> f32 {
    // Parse and analyze packet
    // Extract DNS, TLS, HTTP
    // Compute risk score
    // Return to Kotlin
    0.5  // placeholder
}
```

---

## Part 4: Implementation Timeline

| Week | Milestones |
|------|-----------|
| **1-2** | Kotlin VpnService, TUN setup, permissions, basic UI scaffold |
| **2-4** | C++ packet capture, IP/TCP/UDP parsing, flow tracking, epoll loop |
| **3-5** | Rust DPI: DNS, TLS, HTTP parsers |
| **4-5** | Rust risk scorer, rule matching |
| **5-6** | Room database schema, flow persistence |
| **6-7** | Alert manager, notifications, monitoring dashboard |
| **7** | JNI bridging, integration testing, bug fixes |
| **8** | Performance optimization, battery/CPU profiling |

---

## Part 5: Success Metrics for Phase 1

- ✅ VpnService starts/stops without crashes
- ✅ Captures 99%+ of device traffic (non-root)
- ✅ Extracts DNS, TLS SNI, HTTP host from flows
- ✅ Risk scores computed in <1ms per flow
- ✅ Dashboard updates every 2-3 seconds with live data
- ✅ Alerts shown for CRITICAL/HIGH threats <100ms after detection
- ✅ Battery drain <5% under normal usage (measurable via Android Studio Profiler)
- ✅ Memory footprint <50MB

---

## Part 6: Testing Strategy

### Unit Tests
- C++ packet parser: valid/invalid headers, fragmented packets
- Rust DPI: DNS qname parsing, TLS ClientHello extraction, JA3 fingerprinting
- Kotlin DAO: CRUD operations, query correctness

### Integration Tests
- Full flow: packet capture → C++ parsing → Rust analysis → database write
- JNI calls: Kotlin → C++ → Rust → Kotlin

### Performance Tests
- Throughput: measure packets/sec processed
- Latency: measure time from capture to risk score
- Memory: profile heap, GC pauses

### Device Tests
- Test on Android 11, 12, 13, 14 with various OEMs
- Test with split tunneling enabled/disabled
- Test during network transitions (WiFi ↔ cellular)

---

## Deliverables

1. **Source Code**
   - Kotlin VpnService + UI modules
   - C++ TUN capture + packet parsing engine
   - Rust DPI + risk scoring library
   - JNI/FFI bridge code

2. **Build Artifacts**
   - APK (unsigned for testing)
   - Native library (libzerodef-native.so for multiple ABIs)

3. **Documentation**
   - Architecture diagrams (Mermaid/PlantUML)
   - API documentation (C++, Rust, Kotlin)
   - Integration guide for Phase 2

4. **Database Schema**
   - Room Entity definitions, DAO queries
   - Example data model

5. **Test Suite**
   - Unit tests, integration tests, performance benchmarks

