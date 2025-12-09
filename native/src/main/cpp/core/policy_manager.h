#pragma once

#include <cstdint>
#include <string>
#include <unordered_set>
#include <vector>
#include <mutex>
#include <arpa/inet.h> // For in6_addr
#include <memory>
#include <atomic>

namespace zero {
namespace core {

enum class DoHHandling {
    BLOCK,
    ALLOW,
    MAP
};

enum class Action {
    ALLOW,
    BLOCK,
    ANALYZE,
    PASSTHROUGH
};

enum class RuleType {
    PACKAGE,
    DOMAIN,
    IP, // Can be v4 or v6
    PORT
};

struct PolicyRule {
    RuleType type;
    std::string value;
    Action action;
};

// ... Enums ...

struct PolicyData {
    std::unordered_set<int> excluded_uids;
    std::unordered_set<std::string> blocked_domains;
    std::vector<PolicyRule> rules;
};

class PolicyManager {
public:
    static PolicyManager* instance();

    // Setters (Write - Locked)
    void set_analyze_all(bool analyze) { analyze_all_ = analyze; }
    void set_passthrough_sensitive(bool passthrough) { passthrough_sensitive_ = passthrough; }
    void set_doh_handling(DoHHandling handling) { doh_handling_ = (int)handling; }

    void add_excluded_app(int uid);
    void remove_excluded_app(int uid);
    void add_rule(RuleType type, const std::string& value, Action action);
    void clear_rules();
    void load_blocklist(const std::string& path);
    
    bool is_doh_server(uint32_t ip) const;
    bool is_doh_server(const struct in6_addr& ip) const;

    // Lock-free Read
    Action check_flow(int uid, const std::string& domain, uint32_t dst_ip, uint16_t dst_port) const;

    bool should_analyze(int uid) const;
    bool is_passthrough_sensitive() const { return passthrough_sensitive_; }
    DoHHandling get_doh_handling() const { return (DoHHandling)doh_handling_.load(); }
    bool has_excluded_apps() const;

private:
    PolicyManager();
    
    std::atomic<bool> analyze_all_;
    std::atomic<bool> passthrough_sensitive_;
    std::atomic<int> doh_handling_;

    std::shared_ptr<PolicyData> policy_data_;
    mutable std::mutex write_mutex_; // Protects writes to policy_data_
};

}
}
