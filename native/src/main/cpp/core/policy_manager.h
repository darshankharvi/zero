#pragma once

#include <cstdint>
#include <string>
#include <unordered_set>
#include <vector>
#include <mutex>
#include <arpa/inet.h> // For in6_addr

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

class PolicyManager {
public:
    static PolicyManager* instance();

    void set_analyze_all(bool analyze);
    void set_passthrough_sensitive(bool passthrough);
    void set_doh_handling(DoHHandling handling);

    void add_excluded_app(int uid);
    void remove_excluded_app(int uid);
    
    // New detailed policy
    void add_rule(RuleType type, const std::string& value, Action action);
    void clear_rules();
    
    // Efficient blocklist loading
    void load_blocklist(const std::string& path);
    
    bool is_doh_server(uint32_t ip) const;
    bool is_doh_server(const struct in6_addr& ip) const;

    Action check_flow(int uid, const std::string& domain, uint32_t dst_ip, uint16_t dst_port) const;

    bool should_analyze(int uid) const;
    bool is_passthrough_sensitive() const;
    DoHHandling get_doh_handling() const;

private:
    PolicyManager() : analyze_all_(true), passthrough_sensitive_(false), doh_handling_(DoHHandling::ALLOW) {}
    
    bool analyze_all_;
    bool passthrough_sensitive_;
    DoHHandling doh_handling_;

    std::unordered_set<int> excluded_uids_;
    std::unordered_set<std::string> blocked_domains_; // O(1) lookup
    std::vector<PolicyRule> rules_; 
    mutable std::mutex mutex_;
};

}
}