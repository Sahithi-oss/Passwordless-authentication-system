package com.fido2.auth.dto;

import java.time.Instant;
import java.util.UUID;

public class VaultMetaResponse {

    private boolean initialized;
    private UUID userId;
    private String kdfSalt;
    private Integer kdfIterations;
    private String keyCheckBlob;
    private String keyCheckIv;
    private Instant createdAt;

    public VaultMetaResponse() {
    }

    public static VaultMetaResponse notInitialized() {
        VaultMetaResponse res = new VaultMetaResponse();
        res.setInitialized(false);
        return res;
    }

    public VaultMetaResponse(
            UUID userId,
            String kdfSalt,
            int kdfIterations,
            String keyCheckBlob,
            String keyCheckIv,
            Instant createdAt) {
        this.initialized = true;
        this.userId = userId;
        this.kdfSalt = kdfSalt;
        this.kdfIterations = kdfIterations;
        this.keyCheckBlob = keyCheckBlob;
        this.keyCheckIv = keyCheckIv;
        this.createdAt = createdAt;
    }

    public boolean isInitialized() { return initialized; }
    public void setInitialized(boolean initialized) { this.initialized = initialized; }

    public UUID getUserId() { return userId; }
    public void setUserId(UUID userId) { this.userId = userId; }

    public String getKdfSalt() { return kdfSalt; }
    public void setKdfSalt(String kdfSalt) { this.kdfSalt = kdfSalt; }

    public Integer getKdfIterations() { return kdfIterations; }
    public void setKdfIterations(Integer kdfIterations) { this.kdfIterations = kdfIterations; }

    public String getKeyCheckBlob() { return keyCheckBlob; }
    public void setKeyCheckBlob(String keyCheckBlob) { this.keyCheckBlob = keyCheckBlob; }

    public String getKeyCheckIv() { return keyCheckIv; }
    public void setKeyCheckIv(String keyCheckIv) { this.keyCheckIv = keyCheckIv; }

    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
