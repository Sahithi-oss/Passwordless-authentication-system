package com.fido2.auth.dto;

public class WebAuthnRegisterOptionsRequest {

    private String email;
    private String credentialName;
    private String authenticatorAttachment;

    public WebAuthnRegisterOptionsRequest() {
    }

    public WebAuthnRegisterOptionsRequest(String email, String credentialName, String authenticatorAttachment) {
        this.email = email;
        this.credentialName = credentialName;
        this.authenticatorAttachment = authenticatorAttachment;
    }

    public String getEmail() {
        return email;
    }

    public void setEmail(String email) {
        this.email = email;
    }

    public String getCredentialName() {
        return credentialName;
    }

    public void setCredentialName(String credentialName) {
        this.credentialName = credentialName;
    }

    public String getAuthenticatorAttachment() {
        return authenticatorAttachment;
    }

    public void setAuthenticatorAttachment(String authenticatorAttachment) {
        this.authenticatorAttachment = authenticatorAttachment;
    }
}
