package com.fido2.auth.entity;

import jakarta.persistence.*;
import java.time.Instant;
import java.util.UUID;

/**
 * JPA Entity tracking the website-specific WebAuthn credential lifecycle for a Website Vault entry.
 *
 * Security Note:
 * - Stores ONLY non-sensitive public credential references (credential_id_ref, rp_id, origin, transports)
 *   observed from genuine Relying Party WebAuthn ceremonies via the AegisKey Chrome Extension.
 * - NEVER stores third-party private keys, attestation secrets, or forged credentials.
 * - Status transitions to "Registered" or "Authentication Available" ONLY after a genuine ceremony
 *   completes on the matching external Relying Party domain.
 */
@Entity
@Table(name = "website_credentials", indexes = {
        @Index(name = "idx_website_credentials_user_id", columnList = "user_id"),
        @Index(name = "idx_website_credentials_vault_id", columnList = "website_vault_id"),
        @Index(name = "idx_website_credentials_status", columnList = "user_id, credential_status")
})
public class WebsiteCredential {

    public static final String STATUS_NOT_REGISTERED = "Not Registered";
    public static final String STATUS_REGISTRATION_PENDING = "Registration Pending";
    public static final String STATUS_REGISTERED = "Registered";
    public static final String STATUS_AUTH_AVAILABLE = "Authentication Available";
    public static final String STATUS_INTEGRATION_NOT_SUPPORTED = "Integration Not Supported";
    public static final String STATUS_REGISTRATION_FAILED = "Registration Failed";

    @Id
    @Column(name = "id", nullable = false, updatable = false)
    private UUID id;

    @OneToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "website_vault_id", nullable = false, unique = true)
    private WebsiteVaultEntry websiteVaultEntry;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "user_id", nullable = false)
    private User user;

    @Column(name = "credential_status", nullable = false, length = 60)
    private String credentialStatus = STATUS_NOT_REGISTERED;

    @Column(name = "credential_id_ref", length = 512)
    private String credentialIdRef;

    @Column(name = "rp_id", length = 255)
    private String rpId;

    @Column(name = "relying_party_origin", length = 500)
    private String relyingPartyOrigin;

    @Column(name = "transports", length = 255)
    private String transports;

    @Column(name = "integration_mode", nullable = false, length = 80)
    private String integrationMode = "RP_EXTENSION_OBSERVER";

    @Column(name = "failure_reason", length = 500)
    private String failureReason;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    @Column(name = "last_used_at")
    private Instant lastUsedAt;

    public WebsiteCredential() {
    }

    @PrePersist
    public void prePersist() {
        Instant now = Instant.now();
        if (this.id == null) {
            this.id = UUID.randomUUID();
        }
        if (this.credentialStatus == null || this.credentialStatus.isBlank()) {
            this.credentialStatus = STATUS_NOT_REGISTERED;
        }
        if (this.integrationMode == null || this.integrationMode.isBlank()) {
            this.integrationMode = "RP_EXTENSION_OBSERVER";
        }
        if (this.createdAt == null) {
            this.createdAt = now;
        }
        if (this.updatedAt == null) {
            this.updatedAt = now;
        }
    }

    @PreUpdate
    public void preUpdate() {
        this.updatedAt = Instant.now();
    }

    public UUID getId() {
        return id;
    }

    public void setId(UUID id) {
        this.id = id;
    }

    public WebsiteVaultEntry getWebsiteVaultEntry() {
        return websiteVaultEntry;
    }

    public void setWebsiteVaultEntry(WebsiteVaultEntry websiteVaultEntry) {
        this.websiteVaultEntry = websiteVaultEntry;
    }

    public User getUser() {
        return user;
    }

    public void setUser(User user) {
        this.user = user;
    }

    public String getCredentialStatus() {
        return credentialStatus;
    }

    public void setCredentialStatus(String credentialStatus) {
        this.credentialStatus = credentialStatus;
    }

    public String getCredentialIdRef() {
        return credentialIdRef;
    }

    public void setCredentialIdRef(String credentialIdRef) {
        this.credentialIdRef = credentialIdRef;
    }

    public String getRpId() {
        return rpId;
    }

    public void setRpId(String rpId) {
        this.rpId = rpId;
    }

    public String getRelyingPartyOrigin() {
        return relyingPartyOrigin;
    }

    public void setRelyingPartyOrigin(String relyingPartyOrigin) {
        this.relyingPartyOrigin = relyingPartyOrigin;
    }

    public String getTransports() {
        return transports;
    }

    public void setTransports(String transports) {
        this.transports = transports;
    }

    public String getIntegrationMode() {
        return integrationMode;
    }

    public void setIntegrationMode(String integrationMode) {
        this.integrationMode = integrationMode;
    }

    public String getFailureReason() {
        return failureReason;
    }

    public void setFailureReason(String failureReason) {
        this.failureReason = failureReason;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(Instant createdAt) {
        this.createdAt = createdAt;
    }

    public Instant getUpdatedAt() {
        return updatedAt;
    }

    public void setUpdatedAt(Instant updatedAt) {
        this.updatedAt = updatedAt;
    }

    public Instant getLastUsedAt() {
        return lastUsedAt;
    }

    public void setLastUsedAt(Instant lastUsedAt) {
        this.lastUsedAt = lastUsedAt;
    }
}
