package com.example.zero.util

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

object ThreatScorer {
    private const val KEY_ALIAS = "ZeroEvidenceKey"
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"

    fun getRiskScore(ja3: String, sni: String, quic: Boolean): Int {
        var score = 0
        // Heuristic 1: Suspicious SNI
        if (sni.contains("malware") || sni.contains("track") || sni.contains("adservice")) score += 50
        
        // Heuristic 2: Rare JA3 (Mock)
        if (ja3 == "unknown_hash") score += 20
        
        // Heuristic 3: QUIC on non-standard port (Mock)
        if (quic) score += 5 // QUIC is normal but harder to inspect
        
        return score
    }

    fun encryptEvidence(context: Context, data: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, getSecretKey())
        val iv = cipher.iv
        val encrypted = cipher.doFinal(data)
        
        // Prepend IV len (1 byte) + IV + ciphertext
        // Or just IV + Ciphertext (GCM IV is usually 12 bytes fixed for this param spec if defaults used, but better be explicit)
        // For simplicity: IV (12 bytes) + Ciphertext
        return iv + encrypted
    }

    private fun getSecretKey(): SecretKey {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE)
        keyStore.load(null)
        
        if (!keyStore.containsAlias(KEY_ALIAS)) {
            val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
            keyGenerator.init(
                KeyGenParameterSpec.Builder(KEY_ALIAS,
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .build()
            )
            return keyGenerator.generateKey()
        }
        return keyStore.getKey(KEY_ALIAS, null) as SecretKey
    }
    
    fun saveEvidence(context: Context, id: Int, data: ByteArray): String {
        val encrypted = encryptEvidence(context, data)
        val filename = "evidence_$id.bin"
        val file = File(context.filesDir, filename)
        file.writeBytes(encrypted)
        return file.absolutePath
    }
}