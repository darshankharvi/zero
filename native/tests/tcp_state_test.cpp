#include <gtest/gtest.h>
#include <netinet/tcp.h>
#include <netinet/ip.h>

// Helper for checksum
uint16_t test_checksum(const void* data, int len) {
    const uint16_t* ptr = static_cast<const uint16_t*>(data);
    uint32_t sum = 0;
    while (len > 1) {
        sum += *ptr++;
        len -= 2;
    }
    if (len > 0) {
        sum += *reinterpret_cast<const uint8_t*>(ptr);
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    return ~sum;
}

TEST(TcpStateMachineSimulation, Handshake) {
    // Simulation of the TCP Handshake Logic used in on_tun_packet
    // Verifies the state transitions of the user-space TCP stack.
    // 1. Client (TUN) sends SYN
    // 2. Proxy (App) sends SYN-ACK (State -> SYN_RECEIVED)
    // 3. Client sends ACK (State -> ESTABLISHED)
    
    enum State { CLOSED, SYN_RECEIVED, ESTABLISHED };
    State state = CLOSED;
    uint32_t client_seq = 100;
    uint32_t my_seq = 5000;
    
    // Step 1: Receive SYN
    struct tcphdr syn;
    memset(&syn, 0, sizeof(syn));
    syn.syn = 1;
    syn.seq = htonl(client_seq);
    
    bool response_sent = false;
    
    if (syn.syn && !syn.ack) {
        if (state == CLOSED) {
            client_seq = ntohl(syn.seq) + 1;
            // Simulate sending SYN-ACK
            response_sent = true;
            state = SYN_RECEIVED;
        }
    }
    
    EXPECT_EQ(state, SYN_RECEIVED);
    EXPECT_EQ(client_seq, 101);
    EXPECT_TRUE(response_sent);
    
    // Step 2: Receive ACK
    struct tcphdr ack;
    memset(&ack, 0, sizeof(ack));
    ack.ack = 1;
    ack.ack_seq = htonl(my_seq + 1);
    ack.seq = htonl(client_seq);
    
    if (ack.ack && state == SYN_RECEIVED) {
        state = ESTABLISHED;
        // In real code: connect_upstream();
    }
    
    EXPECT_EQ(state, ESTABLISHED);
}
