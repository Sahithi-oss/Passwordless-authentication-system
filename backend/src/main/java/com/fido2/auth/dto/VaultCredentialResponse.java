package com.fido2.auth.dto;

import java.time.Instant;
import java.util.UUID;

public class VaultCredentialResponse {

    private UUID id;
    private String rpId;
    private String credentialId;
    private String displayName;
    private String nickname;
    private String encryptedBlob;
    private String iv;
    private long signCount;
    private String deviceLabel;
    private Instant createdAt;
    private Instant updatedAt;
    private Instant lastUsedAt;

    public VaultCredentialResponse() {
    }

    public VaultCredentialResponse(
            UUID id,
            String rpId,
            String credentialId,
            String displayName,
            String nickname,
            String encryptedBlob,
            String iv,
            long signCount,
            String deviceLabel,
            Instant createdAt,
            Instant updatedAt,
            Instant lastUsedAt) {
        this.id = id;
        this.rpId = rpId;
        this.credentialId = credentialId;
        this.displayName = displayName;
        this.nickname = nickname;
        this.encryptedBlob = encryptedBlob;
        this.iv = iv;
        this.signCount = signCount;
        this.deviceLabel = deviceLabel;
        this.createdAt = createdAt;
        this.updatedAt = updatedAt;
        this.lastUsedAt = lastUsedAt;
    }

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }

    public String getRpId() { return rpId; }
    public void setRpId(String rpId) { this.rpId = rpId; }

    public String getCredentialId() { return credentialId; }
    public void setCredentialId(String credentialId) { this.credentialId = credentialId; }

    public String getDisplayName() { return displayName; }
    public void setDisplayName(String displayName) { this.displayName = displayName; }

    public String getNickname() { return nickname; }
    public void setNickname(String nickname) { this.nickname = nickname; }

    public String getEncryptedBlob() { return encryptedBlob; }
    public void setEncryptedBlob(String encryptedBlob) { this.encryptedBlob = encryptedBlob; }

    public String getIv() { return iv; }
    public void setIv(String iv) { this.iv = iv; }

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
