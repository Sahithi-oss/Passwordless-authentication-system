package com.aegiskey.demorp.service;

import com.aegiskey.demorp.entity.DemoRpCredential;
import com.aegiskey.demorp.entity.DemoRpUser;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.yubico.webauthn.*;
import com.yubico.webauthn.data.*;
import com.yubico.webauthn.exception.AssertionFailedException;
import com.yubico.webauthn.exception.RegistrationFailedException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedDeque;

/**
 * Yubico java-webauthn-server Relying Party service for the Demo RP (http://localhost:8081).
 * Persists credentials in PostgreSQL and logs every WebAuthn verification step
 * (challenge issued, origin & RP ID check, flags, signature check, counter check).
 */
@Service
public class DemoWebAuthnService {

    private static final Logger log = LoggerFactory.getLogger(DemoWebAuthnService.class);
    private static final int MAX_CEREMONY_LOGS = 200;

    private final PostgresCredentialRepository credentialRepository;
    private final ObjectMapper objectMapper;
    private final RelyingParty relyingParty;
    private final String expectedRpId;
    private final String expectedOrigin;

    private final Map<String, PublicKeyCredentialCreationOptions> pendingRegistrations = new ConcurrentHashMap<>();
    private final Map<String, AssertionRequest> pendingAssertions = new ConcurrentHashMap<>();
    private final Deque<Map<String, Object>> ceremonyLogs = new ConcurrentLinkedDeque<>();

    public DemoWebAuthnService(
            PostgresCredentialRepository credentialRepository,
            ObjectMapper objectMapper,
            @Value("${demo-rp.webauthn.rp-id:localhost}") String rpId,
            @Value("${demo-rp.webauthn.rp-name:Demo Relying Party}") String rpName,
            @Value("${demo-rp.webauthn.origin:http://localhost:8081}") String origin) {
        this.credentialRepository = credentialRepository;
        this.objectMapper = objectMapper;
        this.expectedRpId = rpId;
        this.expectedOrigin = origin;

        RelyingPartyIdentity rpIdentity = RelyingPartyIdentity.builder()
                .id(rpId)
                .name(rpName)
                .build();

        this.relyingParty = RelyingParty.builder()
                .identity(rpIdentity)
                .credentialRepository(credentialRepository)
                .origins(Set.of(origin))
                .allowOriginPort(true)
                .allowUntrustedAttestation(true)
                .build();
    }

    private void recordStep(String ceremonyId, String step, String outcome, String detail) {
        Map<String, Object> entry = new LinkedHashMap<>();
        entry.put("timestamp", Instant.now().toString());
        entry.put("ceremonyId", ceremonyId);
        entry.put("step", step);
        entry.put("outcome", outcome);
        entry.put("detail", detail);
        ceremonyLogs.addFirst(entry);
        while (ceremonyLogs.size() > MAX_CEREMONY_LOGS) {
            ceremonyLogs.pollLast();
        }
        if ("FAIL".equals(outcome)) {
            log.warn("WEBAUTHN_STEP [{}] {}={} — {}", ceremonyId, step, outcome, detail);
        } else {
            log.info("WEBAUTHN_STEP [{}] {}={} — {}", ceremonyId, step, outcome, detail);
        }
    }

    public List<Map<String, Object>> getRecentCeremonyLogs() {
        return new ArrayList<>(ceremonyLogs);
    }

    public Map<String, Object> startRegistration(String username, String displayName) {
        if (username == null || username.isBlank()) {
            throw new IllegalArgumentException("Username is required");
        }
        DemoRpUser user = credentialRepository.getOrCreateUser(username, displayName);
        ByteArray handle;
        try {
            handle = ByteArray.fromBase64Url(user.getUserHandle());
        } catch (Exception e) {
            throw new IllegalStateException("Invalid stored user handle", e);
        }

        UserIdentity userIdentity = UserIdentity.builder()
                .name(user.getUsername())
                .displayName(user.getDisplayName())
                .id(handle)
                .build();

        AuthenticatorSelectionCriteria selection = AuthenticatorSelectionCriteria.builder()
                .residentKey(ResidentKeyRequirement.PREFERRED)
                .userVerification(UserVerificationRequirement.PREFERRED)
                .build();

        PublicKeyCredentialCreationOptions options = relyingParty.startRegistration(
                StartRegistrationOptions.builder()
                        .user(userIdentity)
                        .authenticatorSelection(selection)
                        .timeout(120_000L)
                        .build()
        );

        String ceremonyId = UUID.randomUUID().toString();
        pendingRegistrations.put(ceremonyId, options);
        recordStep(ceremonyId, "CHALLENGE_ISSUED", "OK",
                "Registration challenge issued for rpId=" + expectedRpId + ", origin=" + expectedOrigin);

        try {
            JsonNode parsed = objectMapper.readTree(options.toCredentialsCreateJson());
            JsonNode publicKey = parsed.has("publicKey") ? parsed.get("publicKey") : parsed;
            Map<String, Object> response = new LinkedHashMap<>();
            response.put("ceremonyId", ceremonyId);
            response.put("publicKey", publicKey);
            return response;
        } catch (IOException e) {
            throw new IllegalStateException("Failed to serialize registration options", e);
        }
    }

    public Map<String, Object> finishRegistration(String ceremonyId, JsonNode credentialNode) {
        PublicKeyCredentialCreationOptions requestOptions = pendingRegistrations.remove(ceremonyId);
        if (requestOptions == null) {
            recordStep(ceremonyId, "CHALLENGE_CHECK", "FAIL", "Unknown, used, or expired registration challenge");
            throw new IllegalArgumentException("Unknown or expired registration ceremony");
        }
        if (credentialNode == null || credentialNode.isNull()) {
            throw new IllegalArgumentException("Credential payload is required");
        }

        inspectClientDataOrigin(ceremonyId, credentialNode);

        try {
            String normalizedJson = normalizeCredentialJson(credentialNode);
            PublicKeyCredential<AuthenticatorAttestationResponse, ClientRegistrationExtensionOutputs> pkc =
                    PublicKeyCredential.parseRegistrationResponseJson(normalizedJson);

            RegistrationResult result = relyingParty.finishRegistration(
                    FinishRegistrationOptions.builder()
                            .request(requestOptions)
                            .response(pkc)
                            .build()
            );

            byte[] authDataBytes = pkc.getResponse().getParsedAuthenticatorData().getBytes().getBytes();
            int flags = authDataBytes.length > 32 ? (authDataBytes[32] & 0xFF) : 0;
            boolean up = (flags & 0x01) != 0;
            boolean uv = (flags & 0x04) != 0;
            boolean be = (flags & 0x08) != 0;
            boolean bs = (flags & 0x10) != 0;
            recordStep(ceremonyId, "FLAGS_CHECK", "OK",
                    "UP=" + up + ", UV=" + uv + ", BE=" + be + ", BS=" + bs);
            recordStep(ceremonyId, "SIGNATURE_CHECK", "OK",
                    "Registration attestation verified for rpId=" + expectedRpId);

            String transports = extractTransports(credentialNode);
            UserIdentity user = requestOptions.getUser();
            DemoRpUser dbUser = credentialRepository.getOrCreateUser(user.getName(), user.getDisplayName());
            credentialRepository.saveCredential(
                    dbUser,
                    result.getKeyId().getId(),
                    result.getPublicKeyCose(),
                    result.getSignatureCount(),
                    transports,
                    be,
                    bs
            );

            Map<String, Object> response = new LinkedHashMap<>();
            response.put("verified", true);
            response.put("username", user.getName());
            response.put("displayName", user.getDisplayName());
            response.put("credentialId", result.getKeyId().getId().getBase64Url());
            response.put("signatureCount", result.getSignatureCount());
            response.put("transports", transports);
            response.put("backupEligible", be);
            response.put("backupState", bs);
            response.put("authMethod", "PASSKEY");
            return response;
        } catch (IOException | RegistrationFailedException e) {
            String reason = classifyFailureReason(e.getMessage());
            recordStep(ceremonyId, "VERIFICATION_FAILED", "FAIL", reason + ": " + e.getMessage());
            throw new IllegalArgumentException("Passkey registration verification failed (" + reason + "): " + e.getMessage(), e);
        }
    }

    public Map<String, Object> startLogin(String username) {
        StartAssertionOptions.StartAssertionOptionsBuilder builder = StartAssertionOptions.builder()
                .userVerification(UserVerificationRequirement.PREFERRED)
                .timeout(120_000L);

        if (username != null && !username.isBlank()) {
            builder.username(username.trim().toLowerCase(Locale.ROOT));
        }

        AssertionRequest assertionRequest = relyingParty.startAssertion(builder.build());
        String ceremonyId = UUID.randomUUID().toString();
        pendingAssertions.put(ceremonyId, assertionRequest);
        recordStep(ceremonyId, "CHALLENGE_ISSUED", "OK",
                "Assertion challenge issued for rpId=" + expectedRpId + ", origin=" + expectedOrigin);

        try {
            JsonNode parsed = objectMapper.readTree(assertionRequest.toCredentialsGetJson());
            JsonNode publicKey = parsed.has("publicKey") ? parsed.get("publicKey") : parsed;
            Map<String, Object> response = new LinkedHashMap<>();
            response.put("ceremonyId", ceremonyId);
            response.put("publicKey", publicKey);
            return response;
        } catch (IOException e) {
            throw new IllegalStateException("Failed to serialize login options", e);
        }
    }

    public Map<String, Object> finishLogin(String ceremonyId, JsonNode credentialNode) {
        AssertionRequest assertionRequest = pendingAssertions.remove(ceremonyId);
        if (assertionRequest == null) {
            recordStep(ceremonyId, "CHALLENGE_CHECK", "FAIL", "used or unknown challenge (replay rejected)");
            throw new IllegalArgumentException("Passkey login rejected: used or unknown challenge");
        }
        recordStep(ceremonyId, "CHALLENGE_CHECK", "OK", "Single-use challenge matched and consumed");

        if (credentialNode == null || credentialNode.isNull()) {
            throw new IllegalArgumentException("Assertion payload is required");
        }

        // Explicit pre-verification logging for origin, RP ID hash, flags, and signature counter
        inspectClientDataOrigin(ceremonyId, credentialNode);
        inspectAssertionAuthData(ceremonyId, credentialNode);

        try {
            String normalizedJson = normalizeCredentialJson(credentialNode);
            PublicKeyCredential<AuthenticatorAssertionResponse, ClientAssertionExtensionOutputs> pkc =
                    PublicKeyCredential.parseAssertionResponseJson(normalizedJson);

            AssertionResult result = relyingParty.finishAssertion(
                    FinishAssertionOptions.builder()
                            .request(assertionRequest)
                            .response(pkc)
                            .build()
            );

            if (!result.isSuccess()) {
                recordStep(ceremonyId, "SIGNATURE_CHECK", "FAIL", "signature verification failed");
                throw new IllegalArgumentException("Passkey login rejected: signature verification failed");
            }
            recordStep(ceremonyId, "SIGNATURE_CHECK", "OK", "ECDSA signature verified against stored COSE public key");

            String credIdB64 = result.getCredential().getCredentialId().getBase64Url();
            Optional<DemoRpCredential> storedOpt = credentialRepository.findCredentialEntity(credIdB64);
            long prevCount = storedOpt.map(DemoRpCredential::getSignatureCounter).orElse(0L);
            long newCount = result.getSignatureCount();
            if (prevCount > 0 && newCount <= prevCount) {
                recordStep(ceremonyId, "COUNTER_CHECK", "FAIL",
                        "signature counter replay detected (incoming=" + newCount + ", stored=" + prevCount + ")");
                throw new IllegalArgumentException("Passkey login rejected: signature counter replay detected");
            }
            recordStep(ceremonyId, "COUNTER_CHECK", "OK",
                    "Signature counter advanced (" + prevCount + " -> " + newCount + ")");

            credentialRepository.updateSignatureCount(result.getCredential().getCredentialId(), newCount);

            Map<String, Object> response = new LinkedHashMap<>();
            response.put("authenticated", true);
            response.put("username", result.getUsername());
            response.put("credentialId", credIdB64);
            response.put("signatureCount", newCount);
            response.put("authMethod", "PASSKEY");
            return response;
        } catch (IOException | AssertionFailedException e) {
            String reason = classifyFailureReason(e.getMessage());
            recordStep(ceremonyId, "VERIFICATION_FAILED", "FAIL", reason + ": " + e.getMessage());
            throw new IllegalArgumentException("Passkey login verification failed (" + reason + "): " + e.getMessage(), e);
        }
    }

    private void inspectClientDataOrigin(String ceremonyId, JsonNode credentialNode) {
        try {
            String clientDataB64 = credentialNode.path("response").path("clientDataJSON").asText(null);
            if (clientDataB64 == null) return;
            byte[] decoded = Base64.getUrlDecoder().decode(clientDataB64);
            JsonNode clientData = objectMapper.readTree(new String(decoded, StandardCharsets.UTF_8));
            String actualOrigin = clientData.path("origin").asText("");
            if (!expectedOrigin.equals(actualOrigin)) {
                recordStep(ceremonyId, "ORIGIN_CHECK", "FAIL",
                        "origin mismatch (expected=" + expectedOrigin + ", got=" + actualOrigin + ")");
                throw new IllegalArgumentException(
                        "Passkey verification failed: origin mismatch (expected " + expectedOrigin + ", got " + actualOrigin + ")"
                );
            }
            recordStep(ceremonyId, "ORIGIN_CHECK", "OK", "Origin matched " + actualOrigin);
        } catch (IllegalArgumentException ex) {
            throw ex;
        } catch (Exception ignored) {
            // Let Yubico parser report malformed JSON
        }
    }

    private void inspectAssertionAuthData(String ceremonyId, JsonNode credentialNode) {
        try {
            String authDataB64 = credentialNode.path("response").path("authenticatorData").asText(null);
            if (authDataB64 == null) return;
            byte[] authData = Base64.getUrlDecoder().decode(authDataB64);
            if (authData.length < 37) return;

            byte[] expectedHash = MessageDigest.getInstance("SHA-256")
                    .digest(expectedRpId.getBytes(StandardCharsets.UTF_8));
            byte[] actualHash = Arrays.copyOfRange(authData, 0, 32);
            if (!Arrays.equals(expectedHash, actualHash)) {
                recordStep(ceremonyId, "RPID_CHECK", "FAIL", "RP ID hash mismatch for " + expectedRpId);
                throw new IllegalArgumentException("Passkey verification failed: RP ID mismatch");
            }
            recordStep(ceremonyId, "RPID_CHECK", "OK", "SHA-256(rpId) matched " + expectedRpId);

            int flags = authData[32] & 0xFF;
            boolean up = (flags & 0x01) != 0;
            boolean uv = (flags & 0x04) != 0;
            boolean be = (flags & 0x08) != 0;
            boolean bs = (flags & 0x10) != 0;
            if (!up) {
                recordStep(ceremonyId, "FLAGS_CHECK", "FAIL", "User Present (UP) flag not set");
                throw new IllegalArgumentException("Passkey verification failed: UP flag not set");
            }
            recordStep(ceremonyId, "FLAGS_CHECK", "OK",
                    "UP=" + up + ", UV=" + uv + ", BE=" + be + ", BS=" + bs);

            long incomingCounter = Integer.toUnsignedLong(ByteBuffer.wrap(authData, 33, 4).getInt());
            String credId = credentialNode.path("id").asText(null);
            if (credId != null) {
                credentialRepository.findCredentialEntity(credId).ifPresent(stored -> {
                    if (stored.getSignatureCounter() > 0 && incomingCounter <= stored.getSignatureCounter()) {
                        recordStep(ceremonyId, "COUNTER_CHECK", "FAIL",
                                "signature counter replay detected (incoming=" + incomingCounter + ", stored=" + stored.getSignatureCounter() + ")");
                        throw new IllegalArgumentException("Passkey verification failed: signature counter replay detected");
                    }
                });
            }
        } catch (IllegalArgumentException ex) {
            throw ex;
        } catch (Exception ignored) {
            // Let Yubico parser report malformed bytes
        }
    }

    private String classifyFailureReason(String msg) {
        if (msg == null) return "verification error";
        String lower = msg.toLowerCase(Locale.ROOT);
        if (lower.contains("origin")) return "origin mismatch";
        if (lower.contains("rp id") || lower.contains("rpid")) return "RP ID mismatch";
        if (lower.contains("challenge")) return "challenge mismatch";
        if (lower.contains("signature")) return "signature check failed";
        if (lower.contains("counter")) return "counter check failed";
        return "verification error";
    }

    private String extractTransports(JsonNode credentialNode) {
        JsonNode transportsNode = credentialNode.path("response").path("transports");
        if (transportsNode.isArray() && !transportsNode.isEmpty()) {
            List<String> list = new ArrayList<>();
            transportsNode.forEach(n -> list.add(n.asText()));
            return String.join(",", list);
        }
        return "internal";
    }

    public List<Map<String, Object>> listCredentials() {
        return credentialRepository.findAllCredentials().stream()
                .map(c -> {
                    Map<String, Object> item = new LinkedHashMap<>();
                    item.put("username", c.getUser().getUsername());
                    item.put("credentialId", c.getCredentialId());
                    item.put("signatureCount", c.getSignatureCounter());
                    item.put("transports", c.getTransports());
                    item.put("backupEligible", c.isBackupEligible());
                    item.put("backupState", c.isBackupState());
                    item.put("createdAt", c.getCreatedAt());
                    item.put("lastUsedAt", c.getLastUsedAt());
                    return item;
                })
                .toList();
    }

    private String normalizeCredentialJson(JsonNode credentialNode) throws IOException {
        JsonNode copy = credentialNode.deepCopy();
        if (copy instanceof ObjectNode obj) {
            obj.set("clientExtensionResults", objectMapper.createObjectNode());
        }
        return objectMapper.writeValueAsString(copy);
    }
}
