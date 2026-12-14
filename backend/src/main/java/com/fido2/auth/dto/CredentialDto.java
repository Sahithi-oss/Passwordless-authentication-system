package com.fido2.auth.dto;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public class CredentialDto {

    private UUID id;
    private String credentialIdPreview;
    private String displayName;
    private long signatureCounter;
    private List<String> transports;
    private boolean backupEligible;
    private boolean backupState;
    private boolean uvInitialized;
    private String aaguid;
    private Instant createdAt;
    private Instant lastUsedAt;

    public CredentialDto() {
    }

    public CredentialDto(
            UUID id,
            String credentialIdPreview,
            String displayName,
            long signatureCounter,
            List<String> transports,
            boolean backupEligible,
            boolean backupState,
            boolean uvInitialized,
            String aaguid,
            Instant createdAt,
            Instant lastUsedAt) {
        this.id = id;
        this.credentialIdPreview = credentialIdPreview;
        this.displayName = displayName;
        this.signatureCounter = signatureCounter;
        this.transports = transports;
        this.backupEligible = backupEligible;
        this.backupState = backupState;
        this.uvInitialized = uvInitialized;
        this.aaguid = aaguid;
        this.createdAt = createdAt;
        this.lastUsedAt = lastUsedAt;
    }

    public UUID getId() {
        return id;
    }

    public void setId(UUID id) {
        this.id = id;
    }

    public String getCredentialIdPreview() {
        return credentialIdPreview;
    }

    public void setCredentialIdPreview(String credentialIdPreview) {
        this.credentialIdPreview = credentialIdPreview;
    }

    public String getDisplayName() {
        return displayName;
    }

    public void setDisplayName(String displayName) {
        this.displayName = displayName;
    }

    public long getSignatureCounter() {
        return signatureCounter;
    }

    public void setSignatureCounter(long signatureCounter) {
        this.signatureCounter = signatureCounter;
    }

    public List<String> getTransports() {
        return transports;
    }

    public void setTransports(List<String> transports) {
        this.transports = transports;
    }

    public boolean isBackupEligible() {
        return backupEligible;
    }

    public void setBackupEligible(boolean backupEligible) {
        this.backupEligible = backupEligible;
    }

    public boolean isBackupState() {
        return backupState;
    }

    public void setBackupState(boolean backupState) {
        this.backupState = backupState;
    }

    public boolean isUvInitialized() {
        return uvInitialized;
    }

    public void setUvInitialized(boolean uvInitialized) {
        this.uvInitialized = uvInitialized;
    }

    public String getAaguid() {
        return aaguid;
    }

    public void setAaguid(String aaguid) {
        this.aaguid = aaguid;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(Instant createdAt) {
        this.createdAt = createdAt;
    }

    public Instant getLastUsedAt() {
        return lastUsedAt;
    }

    public void setLastUsedAt(Instant lastUsedAt) {
        this.lastUsedAt = lastUsedAt;
    }
}
