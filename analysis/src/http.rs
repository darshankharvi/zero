use nom::{
    bytes::complete::{tag, take_while1},
    IResult,
};

// Helper to check if a byte is a valid HTTP header character (non-control)
fn is_header_char(c: u8) -> bool {
    c != b'\r' && c != b'\n'
}

// Parse "Host: example.com"
fn parse_host_header(input: &[u8]) -> IResult<&[u8], &[u8]> {
    // We look for "Host: "
    let (input, _) = tag("Host: ")(input)?;
    let (input, host) = take_while1(is_header_char)(input)?;
    Ok((input, host))
}

pub fn extract_http_host(data: &[u8]) -> Option<String> {
    // Simple scan for the Host header.
    
    if data.len() < 10 { return None; }
    
    // Check if it starts with a common HTTP method to reduce false positives
    // Use explicit slice type to handle varying lengths
    let methods: [&[u8]; 7] = [b"GET ", b"POST ", b"PUT ", b"DELETE", b"HEAD ", b"OPTION", b"PATCH"];
    let mut is_http = false;
    for m in methods.iter() {
        if data.starts_with(m) {
            is_http = true;
            break;
        }
    }
    if !is_http { return None; }

    // Search for "Host: "
    // We use a sliding window
    let mut i = 0;
    while i < data.len() {
        // Check for "Host: " at current position (start of line)
        if i == 0 || (data[i-1] == b'\n') {
            if let Ok((_, host_bytes)) = parse_host_header(&data[i..]) {
                // Trim whitespace
                let host_str = String::from_utf8_lossy(host_bytes);
                return Some(host_str.trim().to_string());
            }
        }
        i += 1;
    }
    
    None
}
