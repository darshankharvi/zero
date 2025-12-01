use hkdf::Hkdf;
use sha2::Sha256;
use aes_gcm::{Aes128Gcm, KeyInit};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::aes::{Aes128, cipher::{Block, Key, BlockEncrypt}};
use tls_parser::{parse_tls_plaintext, TlsMessage, TlsMessageHandshake, TlsExtension, parse_tls_extensions, parse_tls_message_handshake};

// QUIC Version 1 Salt
const QUIC_V1_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

// Helper for HKDF-Expand-Label
fn hkdf_expand_label(secret: &[u8], label: &str, context: &[u8], len: usize) -> Option<Vec<u8>> {
    let mut info = Vec::new();
    info.extend_from_slice(&(len as u16).to_be_bytes());
    let label_bytes = label.as_bytes();
    let full_label = [b"tls13 ", label_bytes].concat();
    info.push(full_label.len() as u8);
    info.extend_from_slice(&full_label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);

    let hk = Hkdf::<Sha256>::from_prk(secret).ok()?;
    let mut okm = vec![0u8; len];
    hk.expand(&info, &mut okm).ok()?;
    Some(okm)
}

pub fn parse_quic_initial(data: &[u8]) -> Option<String> {
    if data.len() < 1200 { return None; } 
    
    let first_byte = data[0];
    if (first_byte & 0xC0) != 0xC0 { return None; } 

    if data.len() < 6 { return None; }
    let dcid_len = data[5] as usize;
    if data.len() < 6 + dcid_len { return None; }
    let dcid = &data[6..6 + dcid_len];

    let (initial_secret_prk, _) = Hkdf::<Sha256>::extract(Some(&QUIC_V1_SALT), dcid);
    
    let client_initial_secret = hkdf_expand_label(&initial_secret_prk, "client in", &[], 32)?;
    
    let key = hkdf_expand_label(&client_initial_secret, "quic key", &[], 16)?; 
    let iv = hkdf_expand_label(&client_initial_secret, "quic iv", &[], 12)?;
    let hp_key = hkdf_expand_label(&client_initial_secret, "quic hp", &[], 16)?;

    let mut offset = 6 + dcid_len;
    if data.len() <= offset { return None; }
    let scid_len = data[offset] as usize;
    offset += 1 + scid_len;
    if data.len() <= offset { return None; }
    
    let (token_len, bytes_read) = parse_varint(&data[offset..])?;
    offset += bytes_read;
    offset += token_len as usize; 
    
    let (payload_len, bytes_read) = parse_varint(&data[offset..])?;
    offset += bytes_read; 
    
    let pn_offset = offset;
    if data.len() < pn_offset + 4 { return None; } 

    let sample_offset = pn_offset + 4;
    if data.len() < sample_offset + 16 { return None; }
    let sample = &data[sample_offset..sample_offset + 16];
    
    let ecb = Aes128::new(Key::<Aes128>::from_slice(&hp_key));
    let mut mask_block = Block::<Aes128>::default();
    mask_block.copy_from_slice(sample);
    ecb.encrypt_block(&mut mask_block);
    let mask = mask_block.as_slice();

    let protected_first = data[0];
    let first_byte_mask = mask[0] & 0x0F;
    let unprotected_first = protected_first ^ first_byte_mask;
    
    let pn_len = (unprotected_first & 0x03) as usize + 1;
    
    let mut packet_number: u32 = 0;
    for i in 0..pn_len {
        let protected_byte = data[pn_offset + i];
        let mask_byte = mask[1 + i];
        packet_number = (packet_number << 8) | ((protected_byte ^ mask_byte) as u32);
    }
    
    let header_len = pn_offset + pn_len;
    let auth_tag_len = 16;
    let ciphertext_len = payload_len as usize - pn_len; 
    if ciphertext_len < auth_tag_len { return None; }
    
    let aad = &data[0..header_len];
    let encrypted_payload = &data[header_len..header_len + ciphertext_len];
    
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&iv);
    for i in 0..pn_len {
        nonce[12 - 1 - i] ^= (packet_number >> (8 * i)) as u8;
    }

    let cipher = Aes128Gcm::new(Key::<Aes128>::from_slice(&key));
    let buffer = encrypted_payload.to_vec();
    
    let nonce_ga = aes_gcm::Nonce::from_slice(&nonce);

    if let Ok(plaintext) = cipher.decrypt(
        nonce_ga,
        Payload { msg: &buffer, aad: aad }
    ) {
         return parse_quic_crypto_frame(&plaintext);
    }

    None
}

fn parse_varint(data: &[u8]) -> Option<(u64, usize)> {
    if data.is_empty() { return None; }
    let first = data[0];
    let prefix = first >> 6;
    let len = 1 << prefix; 
    if data.len() < len { return None; }
    
    let mut val: u64 = (first & 0x3F) as u64;
    for i in 1..len {
        val = (val << 8) | (data[i] as u64);
    }
    Some((val, len))
}

fn parse_quic_crypto_frame(plaintext: &[u8]) -> Option<String> {
    let mut cursor = 0;
    while cursor < plaintext.len() {
        let frame_type = plaintext[cursor];
        cursor += 1;
        if frame_type == 0x00 { continue; } 
        if frame_type == 0x01 { return None; } 
        
        if frame_type == 0x06 { 
             let (_offset, len1) = parse_varint(&plaintext[cursor..])?;
             cursor += len1;
             let (length, len2) = parse_varint(&plaintext[cursor..])?;
             cursor += len2;
             
             if cursor + length as usize > plaintext.len() { return None; }
             let crypto_data = &plaintext[cursor..cursor + length as usize];
             
             if let Ok((_, record)) = parse_tls_plaintext(crypto_data) {
                 for msg in record.msg {
                    if let TlsMessage::Handshake(ref handshake) = msg {
                         if let TlsMessageHandshake::ClientHello(ref ch) = handshake {
                             if let Some(exts) = &ch.ext {
                                 if let Ok((_, extensions)) = parse_tls_extensions(exts) {
                                     for ext in extensions {
                                         if let TlsExtension::SNI(sni_vec) = ext {
                                             if let Some((_, name)) = sni_vec.first() {
                                                 return Some(String::from_utf8_lossy(name).to_string());
                                             }
                                         }
                                     }
                                 }
                             }
                         }
                    }
                 }
             }
             
             return parse_tls_handshake_only(crypto_data);
        }
        return None; 
    }
    None
}

fn parse_tls_handshake_only(data: &[u8]) -> Option<String> {
    if data.len() > 0 && data[0] == 0x01 {
         if let Ok((_, msg)) = parse_tls_message_handshake(data) {
             if let TlsMessage::Handshake(handshake) = msg {
                 if let TlsMessageHandshake::ClientHello(ch) = handshake {
                     if let Some(ext_slice) = ch.ext {
                         if let Ok((_, extensions)) = parse_tls_extensions(ext_slice) {
                            for ext in extensions {
                                if let TlsExtension::SNI(sni_vec) = ext {
                                    if let Some((_, name)) = sni_vec.first() {
                                        return Some(String::from_utf8_lossy(name).to_string());
                                    }
                                }
                            }
                        }
                     }
                 }
             }
         }
    }
    None
}