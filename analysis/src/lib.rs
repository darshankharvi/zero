extern crate tls_parser;
extern crate nom;
extern crate libc;

mod quic; 
mod http;
mod risk_scorer;
#[cfg(test)]
mod tests;

use std::slice;
use tls_parser::{parse_tls_plaintext, TlsMessage, TlsMessageHandshake, TlsExtension, parse_tls_extensions};
use risk_scorer::{RiskScorer, FlowMetrics, AnalysisResult};

// --- Risk Analysis ---

#[no_mangle]
pub extern "C" fn analyze_flow_risk(
    metrics: *const FlowMetrics,
    sni: *const i8,
    host: *const i8,
    tls_version: u16,
    app_package: *const i8,
    out_result: *mut AnalysisResult
) {
    if metrics.is_null() || out_result.is_null() {
        return;
    }

    let m_ref = unsafe { &*metrics };
    
    let sni_str = if !sni.is_null() {
        unsafe { std::ffi::CStr::from_ptr(sni as *const _).to_str().ok() }
    } else { None };

    let host_str = if !host.is_null() {
        unsafe { std::ffi::CStr::from_ptr(host as *const _).to_str().ok() }
    } else { None };
    
    let pkg_str = if !app_package.is_null() {
        unsafe { std::ffi::CStr::from_ptr(app_package as *const _).to_str().ok() }
    } else { None };

    // Constructing specific scorer for this call. 
    // Optimization: Use lazy_static! or OnceCell in production for shared state.
    let scorer = RiskScorer::new();
    let res = scorer.score_flow(m_ref, sni_str, host_str, tls_version, pkg_str);

    unsafe {
        *out_result = res;
    }
}

// --- TLS Analysis ---

#[no_mangle]
pub extern "C" fn analyze_tcp_payload(
    data: *const u8,
    len: usize,
    out_sni: *mut u8,
    out_sni_cap: usize,
    out_flags: *mut i32,
) -> i32 {
    if data.is_null() || len == 0 {
        return -1;
    }

    if !out_flags.is_null() {
        unsafe { *out_flags = 0; }
    }

    let slice = unsafe { slice::from_raw_parts(data, len) };

    // 1. Try TLS
    if let Ok((_rem, record)) = parse_tls_plaintext(slice) {
        for msg in record.msg {
            if let TlsMessage::Handshake(TlsMessageHandshake::ClientHello(ch)) = msg {
                if let Some(ext_slice) = ch.ext {
                    if let Ok((_rem, extensions)) = parse_tls_extensions(ext_slice) {
                        for ext in extensions {
                            // Check for SNI
                            if let TlsExtension::SNI(ref sni_vec) = ext {
                                if let Some((_type, name)) = sni_vec.first() {
                                    let name_len = name.len();
                                    if name_len < out_sni_cap {
                                        unsafe {
                                            std::ptr::copy_nonoverlapping(name.as_ptr(), out_sni, name_len);
                                            *out_sni.add(name_len) = 0; 
                                        }
                                        // Continue loop to check for ECH even if SNI found
                                    }
                                }
                            }
                            // Check for ECH (Encrypted Client Hello)
                            // Draft-13+ uses 0xFE0D. Previous drafts used others, but 0xFE0D is standard now.
                            if let TlsExtension::Unknown(type_id, _) = ext {
                                if type_id == tls_parser::TlsExtensionType(0xFE0D) {
                                    if !out_flags.is_null() {
                                        unsafe { *out_flags |= 1; } // Bit 1 = ECH Present
                                    }
                                }
                            }
                        }
                        // If we found SNI (implied by returning > 0 length) we are good.
                        // We return the length of SNI if found, or 0.
                        // But we need to return SNI len.
                        // We need to check if we populated SNI.
                        // Re-scan for SNI length to return it?
                        // Or just return it immediately but we needed to scan ALL extensions for ECH.
                        // So I removed the 'return' inside the loop above.
                    }
                }
            }
        }
    }
    
    // Check if we wrote SNI (look for null terminator or check if first byte is not 0 if we init to 0?)
    // Better: use a local var.
    // Let's refine the logic to be correct and safe.

    // Re-implementing cleanly
    
    let mut found_sni_len = 0;

    if let Ok((_rem, record)) = parse_tls_plaintext(slice) {
        for msg in record.msg {
            if let TlsMessage::Handshake(TlsMessageHandshake::ClientHello(ch)) = msg {
                if let Some(ext_slice) = ch.ext {
                    if let Ok((_rem, extensions)) = parse_tls_extensions(ext_slice) {
                        for ext in extensions {
                            match ext {
                                TlsExtension::SNI(sni_vec) => {
                                    if let Some((_type, name)) = sni_vec.first() {
                                        let name_len = name.len();
                                        if name_len < out_sni_cap {
                                            unsafe {
                                                std::ptr::copy_nonoverlapping(name.as_ptr(), out_sni, name_len);
                                                *out_sni.add(name_len) = 0; 
                                            }
                                            found_sni_len = name_len as i32;
                                        }
                                    }
                                },
                                TlsExtension::Unknown(type_id, _) => {
                                    if type_id == tls_parser::TlsExtensionType(0xFE0D) {
                                        if !out_flags.is_null() {
                                            unsafe { *out_flags |= 1; }
                                        }
                                    }
                                },
                                _ => {}
                            }
                        }
                    }
                }
            }
        }
    }
    
    if found_sni_len > 0 {
        return found_sni_len;
    }
    
    // 2. Try HTTP
    if let Some(host) = http::extract_http_host(slice) {
        let name = host.as_bytes();
        let name_len = name.len();
        if name_len < out_sni_cap {
            unsafe {
                std::ptr::copy_nonoverlapping(name.as_ptr(), out_sni, name_len);
                *out_sni.add(name_len) = 0; 
            }
            return name_len as i32;
        }
    }
    
    0 
}

#[no_mangle]
pub extern "C" fn analyze_tcp_fingerprint(
    data: *const u8,
    len: usize,
) -> i32 {
    if data.is_null() || len == 0 {
        return -1;
    }
    let slice = unsafe { slice::from_raw_parts(data, len) };
    
    if let Ok((_rem, record)) = parse_tls_plaintext(slice) {
         for msg in record.msg {
            if let TlsMessage::Handshake(TlsMessageHandshake::ClientHello(ch)) = msg {
                return ch.ciphers.len() as i32;
            }
         }
    }
    0
}

// --- QUIC / UDP Analysis ---

// Minimal parser for QUIC Initial packet to find SNI
// QUIC packets are encrypted, but the Initial packet header has cleartext (obfuscated)
// Client Hello is inside CRYPTO frame.
// This is complex to do perfectly without a full QUIC stack (decryption required for some parts)
// But Initial packets usually have a predictable structure.
// NOTE: A full production implementation requires header protection removal which needs keys.
// However, for "traffic analysis", we can identify QUIC vs DNS reliably.

#[no_mangle]
pub extern "C" fn analyze_udp_payload(
    data: *const u8,
    len: usize,
) -> i32 {
    if data.is_null() || len == 0 {
        return -1;
    }
    let slice = unsafe { slice::from_raw_parts(data, len) };
    
    // QUIC Detection
    // RFC 9000: Long Header: 1 (1 bit), Fixed (1 bit), Packet Type (2 bits), Reserved (2 bits), PN (2 bits)
    // Initial Type is 0x00. So byte 0 should be 1100xxxx (0xC0 + ...)
    
    let first_byte = slice[0];
    let is_long_header = (first_byte & 0x80) != 0;
    
    if is_long_header {
        if (first_byte & 0x40) != 0 { // Fixed bit must be 1
            let packet_type = (first_byte & 0x30) >> 4;
            if packet_type == 0x00 {
                 return 1; // QUIC Initial
            }
            if packet_type == 0x01 {
                return 1; // QUIC 0-RTT
            }
             if packet_type == 0x02 {
                return 1; // QUIC Handshake
            }
            return 1; // Other Long Header
        }
    } else {
        // Short Header (1-RTT)
        if (first_byte & 0x40) != 0 { // Fixed bit
            return 2; // QUIC Short Header
        }
    }
    
    // DNS Detection (Standard Query)
    if len > 12 {
        // Transaction ID (2), Flags (2), Questions (2), Answer RRs (2), Authority RRs (2), Additional RRs (2)
        // Flags: QR (1 bit) = 0 for Query
        // Opcode (4 bits) = 0 for Standard Query
        
        let flags_high = slice[2];
        let _flags_low = slice[3];
        
        let qr = (flags_high & 0x80) >> 7;
        let opcode = (flags_high & 0x78) >> 3;
        
        // Check for Standard Query (QR=0, Opcode=0)
        if qr == 0 && opcode == 0 {
            // Further validation: Question Count usually 1
             let q_count = ((slice[4] as u16) << 8) | (slice[5] as u16);
             if q_count > 0 {
                 return 100; // DNS Query
             }
        }
    }

    0
}

// QUIC SNI extraction using Header Decryption
#[no_mangle]
pub extern "C" fn analyze_quic_sni(
    data: *const u8,
    len: usize,
    out_sni: *mut u8,
    out_sni_cap: usize,
) -> i32 {
    if data.is_null() || len == 0 {
        return -1;
    }
    let slice = unsafe { slice::from_raw_parts(data, len) };
    
    if let Some(sni) = quic::parse_quic_initial(slice) {
        let name = sni.as_bytes();
        let name_len = name.len();
        if name_len < out_sni_cap {
            unsafe {
                std::ptr::copy_nonoverlapping(name.as_ptr(), out_sni, name_len);
                *out_sni.add(name_len) = 0;
            }
            return name_len as i32;
        }
    }
    0
}
