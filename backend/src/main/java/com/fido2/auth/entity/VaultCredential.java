package com.fido2.auth.entity;

import jakarta.persistence.*;
import java.time.Instant;
import java.util.UUID;

/**
 * Stores a zero-knowledge AES-256-GCM encrypted passkey credential belonging to a user.
 *
 * Security Note:
 * - encryptedBlob and iv store opaque ciphertext only; the server never receives or
 *   decrypts private keys, user handles, or the master password.
 */
@Entity
@Table(
        name = "vault_credentials",
        uniqueConstraints = {
                @UniqueConstraint(name = "uq_vault_credentials_user_cred", columnNames = {"user_id", "credential_id"})
        },
        indexes = {
                @Index(name = "idx_vault_credentials_user_id", columnList = "user_id"),
                @Index(name = "idx_vault_credentials_user_rp", columnList = "user_id, rp_id")
        }
)
public class VaultCredential {

    @Id
    @Column(name = "id", nullable = false, updatable = false)
    private UUID id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "user_id", nullable = false)
    private User user;

    @Column(name = "rp_id", nullable = false, length = 255)
    private String rpId;

    @Column(name = "credential_id", nullable = false, length = 512)
    private String credentialId;

    @Column(name = "display_name", nullable = false, length = 255)
    private String displayName;

    @Column(name = "nickname", length = 150)
    private String nickname;

    @Column(name = "encrypted_blob", nullable = false, columnDefinition = "BYTEA")
    private byte[] encryptedBlob;

    @Column(name = "iv", nullable = false, columnDefinition = "BYTEA")
    private byte[] iv;

    @Column(name = "sign_count", nullable = false)
    private long signCount = 0L;

    @Column(name = "device_label", length = 150)
    private String deviceLabel;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    @Column(name = "last_used_at")
    private Instant lastUsedAt;

    public VaultCredential() {
    }

    @PrePersist
    public void prePersist() {
        Instant now = Instant.now();
        if (this.id == null) this.id = UUID.randomUUID();
        if (this.createdAt == null) this.createdAt = now;
        if (this.updatedAt == null) this.updatedAt = now;
    }

    @PreUpdate
    public void preUpdate() {
        this.updatedAt = Instant.now();
    }

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }

    public User getUser() { return user; }
    public void setUser(User user) { this.user = user; }

    public String getRpId() { return rpId; }
    public void setRpId(String rpId) { this.rpId = rpId; }

    public String getCredentialId() { return credentialId; }
    public void setCredentialId(String credentialId) { this.credentialId = credentialId; }

    public String getDisplayName() { return displayName; }
    public void setDisplayName(String displayName) { this.displayName = displayName; }

    public String getNickname() { return nickname; }
    public void setNickname(String nickname) { this.nickname = nickname; }

    public byte[] getEncryptedBlob() { return encryptedBlob; }
    public void setEncryptedBlob(byte[] encryptedBlob) { this.encryptedBlob = encryptedBlob; }

    public byte[] getIv() { return iv; }
    public void setIv(byte[] iv) { this.iv = iv; }

    public long getSignCount() { return signCount; }
    public void setSignCount(long signCount) { this.signCount = signCount; }

    public String getDeviceLabel() { return deviceLabel; }
    public void setDeviceLabel(String deviceLabel) { this.deviceLabel = deviceLabel; }

    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }

    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }

    public Instant getLastUsedAt() { return lastUsedAt; }
    public void setLastUsedAt(Instant lastUsedAt) { this.lastUsedAt = lastUsedAt; }
}
