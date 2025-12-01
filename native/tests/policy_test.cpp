#include <gtest/gtest.h>
#include "../src/main/cpp/core/policy_manager.h"

TEST(PolicyTest, CheckFlowDefault) {
    auto pm = zero::core::PolicyManager::instance();
    pm->clear_rules();
    // Default should be ANALYZE
    EXPECT_EQ(pm->check_flow(1000, "google.com", 0, 443), zero::core::Action::ANALYZE);
}

TEST(PolicyTest, AddRule) {
    auto pm = zero::core::PolicyManager::instance();
    pm->add_rule(zero::core::RuleType::DOMAIN, "malware", zero::core::Action::BLOCK);
    
    EXPECT_EQ(pm->check_flow(1000, "test.malware.com", 0, 443), zero::core::Action::BLOCK);
}
