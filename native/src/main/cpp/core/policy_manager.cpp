#include "policy_manager.h"
#include <arpa/inet.h>
#include <vector>
#include <sstream>
#include <fstream>
#include <iostream>
#include <android/log.h>
#include <cstring> 

#define LOG_TAG "ZeroPolicy"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

namespace zero {
namespace core {

// Helper for wildcard matching (Keep existing)
bool match_wildcard(const std::string& pattern, const std::string& target) {
    if (pattern.empty()) return false;
    if (target == pattern) return true;
    size_t p_len = pattern.length();
    size_t t_len = target.length();
    if (t_len <= p_len) return false;
    if (target.compare(t_len - p_len, p_len, pattern) != 0) return false;
    return target[t_len - p_len - 1] == '.';
}

// Helper for IP matching (Keep existing)
bool match_ip(const std::string& rule_val, uint32_t target_ip) {
    size_t slash = rule_val.find('/');
    std::string ip_part = rule_val;
    int prefix_len = 32;
    if (slash != std::string::npos) {
        ip_part = rule_val.substr(0, slash);
        try { prefix_len = std::stoi(rule_val.substr(slash + 1)); } catch (...) { return false; }
    }
    struct in_addr addr;
    if (inet_pton(AF_INET, ip_part.c_str(), &addr) != 1) return false;
    uint32_t rule_ip_net = ntohl(addr.s_addr);
    uint32_t target_ip_net = ntohl(target_ip);
    if (prefix_len == 0) return true;
    if (prefix_len >= 32) return rule_ip_net == target_ip_net;
    uint32_t mask = ~((1U << (32 - prefix_len)) - 1);
    return (rule_ip_net & mask) == (target_ip_net & mask);
}

static PolicyManager* g_instance = nullptr;

PolicyManager* PolicyManager::instance() {
    static PolicyManager instance;
    return &instance;
}

PolicyManager::PolicyManager() : analyze_all_(true), passthrough_sensitive_(false), doh_handling_((int)DoHHandling::ALLOW) {
    // Initialize with empty data
    policy_data_ = std::make_shared<PolicyData>();
}

bool PolicyManager::is_doh_server(uint32_t ip) const {
    if (ip == 0x01010101) return true; 
    if (ip == 0x01000001) return true; 
    if (ip == 0x08080808) return true; 
    if (ip == 0x08080404) return true; 
    if (ip == 0x09090909) return true; 
    return false;
}

bool PolicyManager::is_doh_server(const struct in6_addr& ip) const {
    static const uint8_t cf1[16] = {0x26,0x06, 0x47,0x00, 0x47,0x00, 0x00,0x00, 0x00,0x00, 0x00,0x00, 0x00,0x00, 0x11,0x11};
    static const uint8_t cf2[16] = {0x26,0x06, 0x47,0x00, 0x47,0x00, 0x00,0x00, 0x00,0x00, 0x00,0x00, 0x00,0x00, 0x10,0x01};
    static const uint8_t g1[16] = {0x20,0x01, 0x48,0x60, 0x48,0x60, 0x00,0x00, 0x00,0x00, 0x00,0x00, 0x00,0x00, 0x88,0x88};
    static const uint8_t g2[16] = {0x20,0x01, 0x48,0x60, 0x48,0x60, 0x00,0x00, 0x00,0x00, 0x00,0x00, 0x00,0x00, 0x88,0x44};
    if (memcmp(ip.s6_addr, cf1, 16) == 0) return true;
    if (memcmp(ip.s6_addr, cf2, 16) == 0) return true;
    if (memcmp(ip.s6_addr, g1, 16) == 0) return true;
    if (memcmp(ip.s6_addr, g2, 16) == 0) return true;
    return false;
}

// Modifiers - Lock and COW (Copy-On-Write)
void PolicyManager::add_excluded_app(int uid) {
    std::lock_guard<std::mutex> lock(write_mutex_);
    auto new_data = std::make_shared<PolicyData>(*policy_data_);
    new_data->excluded_uids.insert(uid);
    std::atomic_store(&policy_data_, new_data);
}

void PolicyManager::remove_excluded_app(int uid) {
    std::lock_guard<std::mutex> lock(write_mutex_);
    auto new_data = std::make_shared<PolicyData>(*policy_data_);
    new_data->excluded_uids.erase(uid);
    std::atomic_store(&policy_data_, new_data);
}

void PolicyManager::add_rule(RuleType type, const std::string& value, Action action) {
    std::lock_guard<std::mutex> lock(write_mutex_);
    auto new_data = std::make_shared<PolicyData>(*policy_data_);
    new_data->rules.push_back({type, value, action});
    std::atomic_store(&policy_data_, new_data);
}

void PolicyManager::clear_rules() {
    std::lock_guard<std::mutex> lock(write_mutex_);
    auto new_data = std::make_shared<PolicyData>();
    // Preserve excluded apps? Probably yes for usability, but clear implies clear.
    // Let's just clear domains and rules.
    new_data->excluded_uids = policy_data_->excluded_uids;
    std::atomic_store(&policy_data_, new_data);
}

void PolicyManager::load_blocklist(const std::string& path) {
    // 1. Load into temp structure (No Lock)
    auto new_data = std::make_shared<PolicyData>();
    
    std::ifstream infile(path);
    if (!infile.is_open()) {
        LOGE("Failed to open blocklist: %s", path.c_str());
        return;
    }
    
    std::string line;
    int count = 0;
    while (std::getline(infile, line)) {
        if (line.empty() || line[0] == '#') continue;
        std::istringstream iss(line);
        std::string part;
        std::vector<std::string> parts;
        while (iss >> part) parts.push_back(part);
        
        if (parts.size() >= 2 && (parts[0] == "0.0.0.0" || parts[0] == "127.0.0.1")) {
            new_data->blocked_domains.insert(parts[1]);
            count++;
        } else if (parts.size() == 1) {
             new_data->blocked_domains.insert(parts[0]);
             count++;
        }
    }
    LOGI("Loaded %d domains from blocklist (Temp)", count);

    // 2. Copy existing config (Lock held briefly)
    {
        std::lock_guard<std::mutex> lock(write_mutex_);
        new_data->excluded_uids = policy_data_->excluded_uids;
        new_data->rules = policy_data_->rules;
        std::atomic_store(&policy_data_, new_data);
    }
    LOGI("Applied blocklist rules.");
}

// READ Path - Lock Free
Action PolicyManager::check_flow(int uid, const std::string& domain, uint32_t dst_ip, uint16_t dst_port) const {
    // Atomic Load shared_ptr
    auto data = std::atomic_load(&policy_data_);
    
    // 0. Check Fast Hash-based Blocklist
    if (!domain.empty() && data->blocked_domains.count(domain)) {
        return Action::BLOCK;
    }

    // 0. Check DoH Blocking
    if (get_doh_handling() == DoHHandling::BLOCK && !domain.empty()) {
        static const std::vector<std::string> doh_domains = {
            "dns.google", "cloudflare-dns.com", "mozilla.cloudflare-dns.com", "dns.quad9.net", "doh.opendns.com", "dns.adguard.com"
        };
        for (const auto& doh : doh_domains) {
            if (match_wildcard(doh, domain)) return Action::BLOCK;
        }
    }

    // 1. Check Excluded Apps
    if (data->excluded_uids.count(uid)) return Action::PASSTHROUGH;

    // 2. Check specific rules
    for (const auto& rule : data->rules) {
        if (rule.type == RuleType::DOMAIN && !domain.empty()) {
            if (match_wildcard(rule.value, domain)) return rule.action;
        }
        if (rule.type == RuleType::IP) {
            if (match_ip(rule.value, dst_ip)) return rule.action;
        }
        if (rule.type == RuleType::PORT && dst_port == std::stoi(rule.value)) return rule.action;
    }

    // 3. Default
    return analyze_all_ ? Action::ANALYZE : Action::ALLOW;
}

bool PolicyManager::should_analyze(int uid) const {
    auto data = std::atomic_load(&policy_data_);
    if (data->excluded_uids.count(uid)) {
        return false;
    }
    return analyze_all_;
}

bool PolicyManager::has_excluded_apps() const {
    auto data = std::atomic_load(&policy_data_);
    return !data->excluded_uids.empty();
}

}
}