package com.fido2.auth.dto;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public class WebsiteVaultResponse {

    private UUID id;
    private String websiteName;
    private String websiteUrl;
    private String allowedDomain;
    private String email;
    private String category;
    private String passkeyStatus;
    private String securitySettingsUrl;
    private List<String> setupInstructions;
    private Instant createdAt;
    private Instant updatedAt;

    // Website-specific credential lifecycle metadata
    private String credentialStatus;
    private String credentialIdRef;
    private String rpId;
    private String relyingPartyOrigin;
    private String transports;
    private String integrationMode;
    private String failureReason;
    private Instant lastUsedAt;
    private boolean providerSupportsPasskeys;

    public WebsiteVaultResponse() {
    }

    public WebsiteVaultResponse(
            UUID id,
            String websiteName,
            String websiteUrl,
            String allowedDomain,
            String email,
            String category,
            String passkeyStatus,
            String securitySettingsUrl,
            List<String> setupInstructions,
            Instant createdAt,
            Instant updatedAt) {
        this.id = id;
        this.websiteName = websiteName;
        this.websiteUrl = websiteUrl;
        this.allowedDomain = allowedDomain;
        this.email = email;
        this.category = category;
        this.passkeyStatus = passkeyStatus;
        this.securitySettingsUrl = securitySettingsUrl;
        this.setupInstructions = setupInstructions;
        this.createdAt = createdAt;
        this.updatedAt = updatedAt;
    }

    public UUID getId() {
        return id;
    }

    public void setId(UUID id) {
        this.id = id;
    }

    public String getWebsiteName() {
        return websiteName;
    }

    public void setWebsiteName(String websiteName) {
        this.websiteName = websiteName;
    }

    public String getWebsiteUrl() {
        return websiteUrl;
    }

    public void setWebsiteUrl(String websiteUrl) {
        this.websiteUrl = websiteUrl;
    }

    public String getAllowedDomain() {
        return allowedDomain;
    }

    public void setAllowedDomain(String allowedDomain) {
        this.allowedDomain = allowedDomain;
    }

    public String getEmail() {
        return email;
    }

    public void setEmail(String email) {
        this.email = email;
    }

    public String getCategory() {
        return category;
    }

    public void setCategory(String category) {
        this.category = category;
    }

    public String getPasskeyStatus() {
        return passkeyStatus;
    }

    public void setPasskeyStatus(String passkeyStatus) {
        this.passkeyStatus = passkeyStatus;
    }

    public String getSecuritySettingsUrl() {
        return securitySettingsUrl;
    }

    public void setSecuritySettingsUrl(String securitySettingsUrl) {
        this.securitySettingsUrl = securitySettingsUrl;
    }

    public List<String> getSetupInstructions() {
        return setupInstructions;
    }

    public void setSetupInstructions(List<String> setupInstructions) {
        this.setupInstructions = setupInstructions;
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

    public Instant getLastUsedAt() {
        return lastUsedAt;
    }

    public void setLastUsedAt(Instant lastUsedAt) {
        this.lastUsedAt = lastUsedAt;
    }

    public boolean isProviderSupportsPasskeys() {
        return providerSupportsPasskeys;
    }

    public void setProviderSupportsPasskeys(boolean providerSupportsPasskeys) {
        this.providerSupportsPasskeys = providerSupportsPasskeys;
    }
}
