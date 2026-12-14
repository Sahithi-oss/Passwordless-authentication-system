package com.fido2.auth.dto;

import java.time.Instant;
import java.util.UUID;

public class AuthResponse {

    private boolean authenticated;
    private UUID userId;
    private String email;
    private String displayName;
    private String authMethod;
    private Instant accountCreatedAt;
    private Instant loginTimestamp;
    private double verificationTimeMs;
    private long passkeyCount;
    private String message;

    public AuthResponse() {
    }

    public AuthResponse(
            boolean authenticated,
            UUID userId,
            String email,
            String displayName,
            String authMethod,
            Instant accountCreatedAt,
            Instant loginTimestamp,
            double verificationTimeMs,
            long passkeyCount,
            String message) {
        this.authenticated = authenticated;
        this.userId = userId;
        this.email = email;
        this.displayName = displayName;
        this.authMethod = authMethod;
        this.accountCreatedAt = accountCreatedAt;
        this.loginTimestamp = loginTimestamp;
        this.verificationTimeMs = verificationTimeMs;
        this.passkeyCount = passkeyCount;
        this.message = message;
    }

    public boolean isAuthenticated() {
        return authenticated;
    }

    public void setAuthenticated(boolean authenticated) {
        this.authenticated = authenticated;
    }

    public UUID getUserId() {
        return userId;
    }

    public void setUserId(UUID userId) {
        this.userId = userId;
    }

    public String getEmail() {
        return email;
    }

    public void setEmail(String email) {
        this.email = email;
    }

    public String getDisplayName() {
        return displayName;
    }

    public void setDisplayName(String displayName) {
        this.displayName = displayName;
    }

    public String getAuthMethod() {
        return authMethod;
    }

    public void setAuthMethod(String authMethod) {
        this.authMethod = authMethod;
    }

    public Instant getAccountCreatedAt() {
        return accountCreatedAt;
    }

    public void setAccountCreatedAt(Instant accountCreatedAt) {
        this.accountCreatedAt = accountCreatedAt;
    }

    public Instant getLoginTimestamp() {
        return loginTimestamp;
    }

    public void setLoginTimestamp(Instant loginTimestamp) {
        this.loginTimestamp = loginTimestamp;
    }

    public double getVerificationTimeMs() {
        return verificationTimeMs;
    }

    public void setVerificationTimeMs(double verificationTimeMs) {
        this.verificationTimeMs = verificationTimeMs;
    }

    public long getPasskeyCount() {
        return passkeyCount;
    }

    public void setPasskeyCount(long passkeyCount) {
        this.passkeyCount = passkeyCount;
    }

    public String getMessage() {
        return message;
    }

    public void setMessage(String message) {
        this.message = message;
    }
}
