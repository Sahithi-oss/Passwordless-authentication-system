package com.fido2.auth.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

import java.util.List;
import java.util.UUID;

/**
 * Payload sent by the AegisKey Chrome Extension when it observes a genuine
 * WebAuthn ceremony (registration or authentication) on a real external Relying Party.
 *
 * Contains ONLY public metadata (never private keys or secrets).
 */
public class WebsiteCredentialEventRequest {

    @NotBlank(message = "Event type is required (REGISTER_SUCCESS, REGISTER_FAILED, AUTH_SUCCESS)")
    private String eventType;

    private UUID websiteVaultId;

    @NotBlank(message = "Origin is required")
    @Size(max = 500)
    private String origin;

    @Size(max = 255)
    private String rpId;

    @Size(max = 512)
    private String credentialId;

    private List<String> transports;

    @Size(max = 500)
    private String errorMessage;

    public WebsiteCredentialEventRequest() {
    }

    public String getEventType() {
        return eventType;
    }

    public void setEventType(String eventType) {
        this.eventType = eventType;
    }

    public UUID getWebsiteVaultId() {
        return websiteVaultId;
    }

    public void setWebsiteVaultId(UUID websiteVaultId) {
        this.websiteVaultId = websiteVaultId;
    }

    public String getOrigin() {
        return origin;
    }

    public void setOrigin(String origin) {
        this.origin = origin;
    }

    public String getRpId() {
        return rpId;
    }

    public void setRpId(String rpId) {
        this.rpId = rpId;
    }

    public String getCredentialId() {
        return credentialId;
    }

    public void setCredentialId(String credentialId) {
        this.credentialId = credentialId;
    }

    public List<String> getTransports() {
        return transports;
    }

    public void setTransports(List<String> transports) {
        this.transports = transports;
    }

    public String getErrorMessage() {
        return errorMessage;
    }

    public void setErrorMessage(String errorMessage) {
        this.errorMessage = errorMessage;
    }
}
