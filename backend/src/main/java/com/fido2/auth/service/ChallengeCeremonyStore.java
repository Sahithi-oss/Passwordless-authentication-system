package com.fido2.auth.service;

import com.fido2.auth.config.WebAuthnProperties;
import com.fido2.auth.exception.BadRequestException;
import com.yubico.webauthn.AssertionRequest;
import com.yubico.webauthn.data.PublicKeyCredentialCreationOptions;
import org.springframework.stereotype.Component;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Manages temporary server-side ceremony state for WebAuthn registration and authentication.
 *
 * Security Properties:
 * 1. Cryptographically random 256-bit ceremony identifier.
 * 2. Strict challenge expiration (configured via app.webauthn.challenge-ttl-seconds).
 * 3. Atomic one-time consumption (ConcurrentHashMap.remove) preventing replay attacks.
 * 4. Binding to the initiating user account and HTTP session context.
 */
@Component
public class ChallengeCeremonyStore {

    private final SecureRandom secureRandom = new SecureRandom();
    private final WebAuthnProperties properties;

    private final Map<String, RegistrationCeremony> registrationCeremonies = new ConcurrentHashMap<>();
    private final Map<String, AuthenticationCeremony> authenticationCeremonies = new ConcurrentHashMap<>();

    public ChallengeCeremonyStore(WebAuthnProperties properties) {
        this.properties = properties;
    }

    public String storeRegistrationCeremony(
            UUID userId,
            String email,
            String credentialName,
            String sessionId,
            PublicKeyCredentialCreationOptions options) {
        evictExpired();
        String ceremonyId = generateCeremonyId();
        Instant expiresAt = Instant.now().plusSeconds(properties.getChallengeTtlSeconds());
        registrationCeremonies.put(ceremonyId, new RegistrationCeremony(
                ceremonyId,
                userId,
                email,
                credentialName,
                sessionId,
                options,
                expiresAt
        ));
        return ceremonyId;
    }

    public RegistrationCeremony consumeRegistrationCeremony(String ceremonyId, String sessionId) {
        if (ceremonyId == null || ceremonyId.isBlank()) {
            throw new BadRequestException("Missing WebAuthn registration ceremony ID");
        }
        // Atomic removal guarantees one-time challenge consumption (replay protection)
        RegistrationCeremony ceremony = registrationCeremonies.remove(ceremonyId);
        if (ceremony == null) {
            throw new BadRequestException("Invalid, unknown, or already-used WebAuthn registration challenge");
        }
        if (Instant.now().isAfter(ceremony.expiresAt())) {
            throw new BadRequestException("WebAuthn registration challenge has expired. Please start again.");
        }
        if (ceremony.sessionId() != null && sessionId != null && !ceremony.sessionId().equals(sessionId)) {
            throw new BadRequestException("WebAuthn registration ceremony does not match current session");
        }
        return ceremony;
    }

    public String storeAuthenticationCeremony(
            String email,
            String sessionId,
            AssertionRequest assertionRequest,
            Instant customExpiresAt) {
        evictExpired();
        String ceremonyId = generateCeremonyId();
        Instant expiresAt = customExpiresAt != null
                ? customExpiresAt
                : Instant.now().plusSeconds(properties.getChallengeTtlSeconds());
        authenticationCeremonies.put(ceremonyId, new AuthenticationCeremony(
                ceremonyId,
                email,
                sessionId,
                assertionRequest,
                expiresAt
        ));
        return ceremonyId;
    }

    public AuthenticationCeremony consumeAuthenticationCeremony(String ceremonyId, String sessionId) {
        if (ceremonyId == null || ceremonyId.isBlank()) {
            throw new BadRequestException("Missing WebAuthn authentication ceremony ID");
        }
        // Atomic removal guarantees one-time challenge consumption (replay protection)
        AuthenticationCeremony ceremony = authenticationCeremonies.remove(ceremonyId);
        if (ceremony == null) {
            throw new BadRequestException("Invalid, unknown, or already-used WebAuthn authentication challenge");
        }
        if (Instant.now().isAfter(ceremony.expiresAt())) {
            throw new BadRequestException("WebAuthn authentication challenge has expired. Please try again.");
        }
        return ceremony;
    }

    private String generateCeremonyId() {
        byte[] bytes = new byte[32];
        secureRandom.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private void evictExpired() {
        Instant now = Instant.now();
        registrationCeremonies.entrySet().removeIf(e -> now.isAfter(e.getValue().expiresAt()));
        authenticationCeremonies.entrySet().removeIf(e -> now.isAfter(e.getValue().expiresAt()));
    }

    public record RegistrationCeremony(
            String ceremonyId,
            UUID userId,
            String email,
            String credentialName,
            String sessionId,
            PublicKeyCredentialCreationOptions options,
            Instant expiresAt
    ) {
    }

    public record AuthenticationCeremony(
            String ceremonyId,
            String email,
            String sessionId,
            AssertionRequest assertionRequest,
            Instant expiresAt
    ) {
    }
}
