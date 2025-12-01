# Fix Report

## Issues Identified
1. **ANR & High CPU Usage:** The application was experiencing ANRs and high CPU usage (51%) due to a busy loop in the `ZeroEpollLoop` native thread. The loop was repeatedly calling `process_connection_completion_events()` without waiting for events, resulting in massive log spam ("Failed to read from completion_event_fd_: Try again") and resource exhaustion.
2. **UDP Packet Drops:** UDP packets (specifically DNS queries) were being dropped immediately because the `UdpProxyConnection` was still in a `PENDING_SETUP` state when the packets arrived. This caused connectivity issues and retries.

## Changes Made

### 1. Native Epoll Loop Optimization (`native/src/main/cpp/core/epoll_loop.cpp`)
- **Removed Unconditional Call:** Removed the explicit, unconditional call to `process_connection_completion_events()` at the end of the main event loop. The event loop now correctly relies on `epoll_wait` to wake up when `completion_event_fd_` is signaled.
- **Silent EAGAIN Handling:** Modified `process_connection_completion_events()` to gracefully handle `EAGAIN` (Try again) and `EWOULDBLOCK` errors without logging. This prevents log spam if spurious wakeups occur.

### 2. UDP Packet Buffering (`native/src/main/cpp/udp/user_udp.cpp`, `native/src/main/cpp/udp/user_udp.h`)
- **Added Buffering:** Implemented a `pending_packets_` buffer in `UdpProxyConnection`.
- **Logic Update:** 
    - In `on_tun_packet`, if the connection is pending (`upstream_fd_ == -1`), packets are now buffered (up to 16 packets) instead of being dropped.
    - In `complete_setup`, successful connections now automatically flush and process any buffered packets, ensuring no data is lost during the connection setup phase.
- **Telemetry Correction:** Adjusted byte counting logic during the flush to avoid double-counting data usage stats.

## Next Steps
- Build and run the application.
- Monitor logs for "ZeroEpollLoop" to ensure the error spam is gone.
- Monitor "ZeroUserUdp" to verify that packets are being buffered and processed (you may see replayed packet logs with valid FDs).
