package com.example.zero

import com.example.zero.util.ThreatScorer
import org.junit.Assert.assertEquals
import org.junit.Test

class ThreatScorerTest {
    @Test
    fun testRiskScore() {
        assertEquals(50, ThreatScorer.getRiskScore("", "malware.com", false))
        assertEquals(0, ThreatScorer.getRiskScore("normal", "google.com", false))
    }
}