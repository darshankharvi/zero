#[cfg(test)]
mod tests {
    use crate::*;
    use std::ffi::CStr;

    #[test]
    fn test_analyze_http_payload() {
        let payload = b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Test\r\n\r\n";
        let mut out_sni = vec![0u8; 256];
        
        let len = analyze_tcp_payload(
            payload.as_ptr(),
            payload.len(),
            out_sni.as_mut_ptr(),
            out_sni.len(),
            std::ptr::null_mut(),
        );
        
        assert!(len > 0);
        let sni_cstr = unsafe { CStr::from_ptr(out_sni.as_ptr() as *const i8) };
        assert_eq!(sni_cstr.to_str().unwrap(), "example.com");
    }

    #[test]
    fn test_analyze_tls_payload() {
        // Minimal Client Hello with SNI "example.com"
        // This is a hardcoded binary blob of a valid Client Hello
        let payload: [u8; 100] = [
            0x16, 0x03, 0x01, 0x00, 0x5F, 0x01, 0x00, 0x00, 0x5B, 0x03, 0x03, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04,
            0x00, 0x02, 0x00, 0x01, 0x01, 0x00, 0x00, 0x2E, 0x00, 0x00, 0x00, 0x0E, 0x00, 0x0C, 0x00,
            0x00, 0x09, 0x65, 0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65, 0x2E, 0x63, 0x6F, 0x6D, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
        ]; 
        // This test is mainly to ensure no crash on partial data
        let mut out_sni = vec![0u8; 256];
        analyze_tcp_payload(payload.as_ptr(), payload.len(), out_sni.as_mut_ptr(), out_sni.len(), std::ptr::null_mut());
    }
    
    #[test]
    fn test_analyze_dns_payload() {
        // Header: ID(2) Flags(2) QD(1) AN(0) NS(0) AR(0)
        // Query: 3www6google3com0 Type(1) Class(1)
        let payload: [u8; 30] = [
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x03, 0x77, 0x77, 0x77, 0x06, 0x67, 0x6F, 0x6F, 0x67, 0x6C, 0x65, 0x03, 0x63, 0x6F, 0x6D, 0x00,
            0x00, 0x01 // Type A
        ];
        
        let res = analyze_udp_payload(payload.as_ptr(), payload.len());
        assert_eq!(res, 100); // DNS
    }

    #[test]
    fn test_analyze_quic_malformed() {
        let mut out_sni = vec![0u8; 256];
        // Too short
        let short_payload = [0xC0, 0x00]; 
        let res = analyze_quic_sni(short_payload.as_ptr(), short_payload.len(), out_sni.as_mut_ptr(), out_sni.len());
        assert_eq!(res, 0); // Should fail gracefully
        
        // Malformed varint
        let malformed_payload = [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]; 
        let res2 = analyze_quic_sni(malformed_payload.as_ptr(), malformed_payload.len(), out_sni.as_mut_ptr(), out_sni.len());
        assert_eq!(res2, 0);
    }
}
