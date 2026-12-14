package com.fido2.auth.security;

import java.io.Serializable;
import java.time.Instant;
import java.util.UUID;

public class AuthenticatedSessionUser implements Serializable {

    private static final long serialVersionUID = 1L;

    private final UUID userId;
    private final String email;
    private final String displayName;
    private final String authMethod;
    private final Instant authenticatedAt;
    private final double verificationTimeMs;

    public AuthenticatedSessionUser(
            UUID userId,
            String email,
            String displayName,
            String authMethod,
            Instant authenticatedAt,
            double verificationTimeMs) {
        this.userId = userId;
        this.email = email;
        this.displayName = displayName;
        this.authMethod = authMethod;
        this.authenticatedAt = authenticatedAt;
        this.verificationTimeMs = verificationTimeMs;
    }

    public UUID getUserId() {
        return userId;
    }

    public String getEmail() {
        return email;
    }

    public String getDisplayName() {
        return displayName;
    }

    public String getAuthMethod() {
        return authMethod;
    }

    public Instant getAuthenticatedAt() {
        return authenticatedAt;
    }

    public double getVerificationTimeMs() {
        return verificationTimeMs;
    }
}
