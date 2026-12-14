package com.fido2.auth.entity;

import jakarta.persistence.*;
import java.time.Instant;
import java.util.UUID;

/**
 * Stores zero-knowledge PBKDF2-SHA256 KDF metadata and encrypted key-check ciphertext
 * for a user's encrypted passkey vault.
 *
 * Security Note:
 * - Never stores the master password or derived AES-256-GCM key.
 */
@Entity
@Table(name = "vault_meta")
public class VaultMeta {

    @Id
    @Column(name = "user_id", nullable = false, updatable = false)
    private UUID userId;

    @OneToOne(fetch = FetchType.LAZY, optional = false)
    @MapsId
    @JoinColumn(name = "user_id", nullable = false)
    private User user;

    @Column(name = "kdf_salt", nullable = false, length = 255)
    private String kdfSalt;

    @Column(name = "kdf_iterations", nullable = false)
    private int kdfIterations;

    @Column(name = "key_check_blob", nullable = false, columnDefinition = "TEXT")
    private String keyCheckBlob;

    @Column(name = "key_check_iv", nullable = false, length = 128)
    private String keyCheckIv;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    public VaultMeta() {
    }

    @PrePersist
    public void prePersist() {
        if (this.createdAt == null) {
            this.createdAt = Instant.now();
        }
    }

    public UUID getUserId() { return userId; }
    public void setUserId(UUID userId) { this.userId = userId; }

    public User getUser() { return user; }
    public void setUser(User user) { this.user = user; }

    public String getKdfSalt() { return kdfSalt; }
    public void setKdfSalt(String kdfSalt) { this.kdfSalt = kdfSalt; }

    public int getKdfIterations() { return kdfIterations; }
    public void setKdfIterations(int kdfIterations) { this.kdfIterations = kdfIterations; }

    public String getKeyCheckBlob() { return keyCheckBlob; }
    public void setKeyCheckBlob(String keyCheckBlob) { this.keyCheckBlob = keyCheckBlob; }

    public String getKeyCheckIv() { return keyCheckIv; }
    public void setKeyCheckIv(String keyCheckIv) { this.keyCheckIv = keyCheckIv; }

    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
