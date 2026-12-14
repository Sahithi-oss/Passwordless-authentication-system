package com.fido2.auth.dto;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;

public class WebAuthnLoginVerifyRequest {

    @NotBlank(message = "Ceremony ID is required")
    private String ceremonyId;

    @NotNull(message = "WebAuthn assertion credential payload is required")
    private JsonNode credential;

    public WebAuthnLoginVerifyRequest() {
    }

    public WebAuthnLoginVerifyRequest(String ceremonyId, JsonNode credential) {
        this.ceremonyId = ceremonyId;
        this.credential = credential;
    }

    public String getCeremonyId() {
        return ceremonyId;
    }

    public void setCeremonyId(String ceremonyId) {
        this.ceremonyId = ceremonyId;
    }

    public JsonNode getCredential() {
        return credential;
    }

    public void setCredential(JsonNode credential) {
        this.credential = credential;
    }
}
