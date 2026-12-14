package com.fido2.auth.dto;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;

public class WebAuthnRegisterVerifyRequest {

    @NotBlank(message = "Ceremony ID is required")
    private String ceremonyId;

    private String credentialName;

    @NotNull(message = "WebAuthn registration credential payload is required")
    private JsonNode credential;

    public WebAuthnRegisterVerifyRequest() {
    }

    public WebAuthnRegisterVerifyRequest(String ceremonyId, String credentialName, JsonNode credential) {
        this.ceremonyId = ceremonyId;
        this.credentialName = credentialName;
        this.credential = credential;
    }

    public String getCeremonyId() {
        return ceremonyId;
    }

    public void setCeremonyId(String ceremonyId) {
        this.ceremonyId = ceremonyId;
    }

    public String getCredentialName() {
        return credentialName;
    }

    public void setCredentialName(String credentialName) {
        this.credentialName = credentialName;
    }

    public JsonNode getCredential() {
        return credential;
    }

    public void setCredential(JsonNode credential) {
        this.credential = credential;
    }
}
