# Network Technology Status Report

## Implemented Technologies
The following advanced network technologies are **Confirmed Properly Implemented**:

1.  **QUIC & HTTP/3**:
    *   **Status**: **Implemented**.
    *   **Details**: The `analysis/src/quic.rs` module implements a full decryption pipeline for QUIC Initial packets. It correctly derives keys using the standard QUIC v1 Salt, decrypts the header and payload, parses the CRYPTO frame, extracts the inner TLS ClientHello, and parses the SNI. This allows "Zero" to filter HTTP/3 traffic by domain, which is a sophisticated capability.

2.  **DoH (DNS over HTTPS)**:
    *   **Status**: **Implemented (Blocking Only)**.
    *   **Details**: The `PolicyManager` (`native/src/main/cpp/core/policy_manager.cpp`) contains hardcoded IP lists (Cloudflare, Google, Quad9, etc.) and domain lists (`dns.google`, `doh.opendns.com`) to detect DoH. It does **not** decrypt or inspect DoH content (which would require Man-in-the-Middle SSL decryption, generally out of scope for a non-root mobile VPN). The blocking logic is sound.

3.  **DoT (DNS over TLS)**:
    *   **Status**: **Not Explicitly Handled / Implicitly Blocked**.
    *   **Details**: Traffic to port 853 (standard DoT) is treated as generic TCP. If the policy is to block known DNS providers, the IP-based rules will block DoT connections to 1.1.1.1 or 8.8.8.8. However, there is no specific ALPN or port 853 parsing logic to dissect DoT packets.

4.  **IPv6**:
    *   **Status**: **Fully Implemented**.
    *   **Details**: Parallel implementations `user_tcp_v6.cpp` and `user_udp_v6.cpp` provide full feature parity with IPv4.

## Missing or Partial Technologies

1.  **ECH (Encrypted Client Hello)**:
    *   **Status**: **Not Implemented**.
    *   **Details**: The `tls-parser` library and the `http.rs`/`quic.rs` logic look for standard SNI extensions. If a client uses ECH (ESNI), the SNI is encrypted. The current implementation will fail to find the SNI and will fall back to "Allow" (default) or "Block" depending on policy. It does not attempt to identify ECH extensions specifically.
    *   **Impact**: Users connecting to ECH-enabled sites (like Cloudflare behind-the-scenes) may bypass domain-based rules if the SNI is hidden.

2.  **MPTCP (Multipath TCP)**:
    *   **Status**: **Ignored**.
    *   **Details**: The TCP stack explicitly checks for Option Kind 30 (MPTCP) and comments `// Ignore MPTCP`. This effectively strips MPTCP capabilities, forcing the connection to standard single-path TCP.
    *   **Impact**: This is acceptable for a VPN (terminating MPTCP is complex), but technically it means MPTCP is *not* supported end-to-end.

## Summary
The app is **Enterprise-Grade** for the technologies it implements (QUIC, IPv6, Standard TCP/UDP). It handles modern encrypted traffic (HTTP/3) better than most open-source VPNs. Support for cutting-edge privacy features like ECH is the only notable gap, which is common even in commercial products today.
