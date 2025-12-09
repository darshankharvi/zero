use std::collections::HashSet;

#[repr(C)]
pub struct FlowMetrics {
    pub flow_id: u32,
    pub packet_rate_pps: f32,
    pub bytes_up: u32,
    pub bytes_down: u32,
    pub timestamp: u64,
}

#[repr(C)]
pub struct AnalysisResult {
    pub score: f32,
    pub threat_level: i32, // 0=None, 1=Low, 2=Medium, 3=High, 4=Critical
    pub is_new_domain: bool,
}

pub struct RiskScorer {
    phishing_domains: HashSet<String>,
}

impl RiskScorer {
    pub fn new() -> Self {
        let mut phishing_domains = HashSet::new();
        phishing_domains.insert("malicious.test".to_string());
        phishing_domains.insert("phishing.site".to_string());
        
        Self {
            phishing_domains,
        }
    }

    pub fn score_flow(
        &self, 
        metrics: &FlowMetrics, 
        sni: Option<&str>, 
        host: Option<&str>,
        tls_version: u16,
        app_package: Option<&str>
    ) -> AnalysisResult {
        let mut score: f32 = 0.0;
        
        let domain = sni.or(host);

        // Rule 1: Known C2/Phishing
        if let Some(d) = domain {
            if self.phishing_domains.contains(d) {
                score += 0.5;
            }
        }

        // Rule 2: Newly seen (Mocked as false for now, requires persistence)
        let is_new = false; 
        if is_new {
            score += 0.15;
        }

        // Rule 3: Unusual Time (Simple check, assumes UTC/Local alignment issues, skipping for simplicity or mocking)
        // ...

        // Rule 4: Large inbound to messaging
        if let Some(pkg) = app_package {
            if (pkg.contains("whatsapp") || pkg.contains("telegram")) && metrics.bytes_down > 100_000 && metrics.bytes_up < 1_000 {
                score += 0.3;
            }
        }

        // Rule 5: Rapid Burst
        if metrics.packet_rate_pps > 1000.0 {
            score += 0.15;
        }

        // Rule 6: Weak TLS (TLS 1.1 or older)
        // 0x0303 is TLS 1.2. 0x0304 is TLS 1.3.
        if tls_version > 0 && tls_version < 0x0303 {
            score += 0.1;
        }

        // Rule 7: DGA
        if let Some(d) = domain {
            if self.is_likely_dga(d) {
                score += 0.25;
            }
        }

        let final_score = score.min(1.0);
        let threat_level = match final_score {
            s if s < 0.2 => 0, // None
            s if s < 0.4 => 1, // Low
            s if s < 0.6 => 2, // Medium
            s if s < 0.8 => 3, // High
            _ => 4,            // Critical
        };

        AnalysisResult {
            score: final_score,
            threat_level,
            is_new_domain: is_new,
        }
    }

    fn is_likely_dga(&self, domain: &str) -> bool {
        let parts: Vec<&str> = domain.split('.').collect();
        if let Some(label) = parts.first() {
            if label.len() > 15 {
                let vowels = label.chars().filter(|c| matches!(c, 'a'|'e'|'i'|'o'|'u')).count();
                // Low vowel ratio
                if (vowels as f32 / label.len() as f32) < 0.25 {
                    return true;
                }
            }
        }
        false
    }
}
