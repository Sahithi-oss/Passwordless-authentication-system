package com.fido2.auth;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fido2.auth.dto.RegisterUserRequest;
import com.fido2.auth.entity.SecurityActivity;
import com.fido2.auth.repository.*;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/**
 * Integration tests for Phase 5 & Phase 6 Zero-Knowledge Encrypted Vault API (/api/vault/*):
 * - Authentication enforcement (401 without session)
 * - Vault metadata CRUD & KDF/IV/salt validation
 * - Encrypted credential lifecycle (POST, GET, PUT rename/signCount/re-encrypt, DELETE)
 * - Strict cross-user ownership isolation (403 Forbidden)
 * - Zero-knowledge payload hardening (reject plaintext JWK, unknown fields, oversized blobs)
 * - Security Activity recording (VAULT_PASSKEY_CREATED, VAULT_PASSKEY_USED, VAULT_PASSKEY_DELETED,
 *   VAULT_UNLOCKED, DOMAIN_MISMATCH_BLOCKED)
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class VaultControllerIntegrationTest {

    private static final SecureRandom RANDOM = new SecureRandom();

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private PasskeyCredentialRepository credentialRepository;

    @Autowired
    private WebsiteVaultRepository websiteVaultRepository;

    @Autowired
    private WebsiteCredentialRepository websiteCredentialRepository;

    @Autowired
    private VaultCredentialRepository vaultCredentialRepository;

    @Autowired
    private VaultMetaRepository vaultMetaRepository;

    @Autowired
    private SecurityActivityRepository securityActivityRepository;

    @BeforeEach
    void setUp() {
        securityActivityRepository.deleteAll();
        websiteCredentialRepository.deleteAll();
        websiteVaultRepository.deleteAll();
        vaultCredentialRepository.deleteAll();
        vaultMetaRepository.deleteAll();
        credentialRepository.deleteAll();
        userRepository.deleteAll();
    }

    private MockHttpSession registerAndGetSession(String name, String email) throws Exception {
        RegisterUserRequest req = new RegisterUserRequest(name, email, "StrongSecret#2026", "StrongSecret#2026");
        MvcResult result = mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(req)))
                .andExpect(status().isCreated())
                .andReturn();
        return (MockHttpSession) result.getRequest().getSession(false);
    }

    private static String randomB64Url(int numBytes) {
        byte[] bytes = new byte[numBytes];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    @Test
    @DisplayName("1. Unauthenticated requests to /api/vault/* are rejected with 401")
    void unauthenticatedVaultRequestsRejected() throws Exception {
        mockMvc.perform(get("/api/vault/meta"))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(get("/api/vault/credentials"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("2. Vault metadata PUT/GET round-trip and KDF/IV/salt validation")
    void vaultMetaRoundTripAndValidation() throws Exception {
        MockHttpSession session = registerAndGetSession("Alice Vault", "alice.meta@example.edu");

        // Initially not initialized
        mockMvc.perform(get("/api/vault/meta").session(session))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.initialized").value(false));

        // Valid PUT
        Map<String, Object> validMeta = Map.of(
                "kdfSalt", randomB64Url(16),
                "kdfIterations", 600000,
                "keyCheckBlob", randomB64Url(48),
                "keyCheckIv", randomB64Url(12)
        );
        mockMvc.perform(put("/api/vault/meta")
                        .session(session)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(validMeta)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.initialized").value(true))
                .andExpect(jsonPath("$.kdfIterations").value(600000));

        // Invalid: iterations below 600,000
        Map<String, Object> weakIterations = Map.of(
                "kdfSalt", randomB64Url(16),
                "kdfIterations", 100000,
                "keyCheckBlob", randomB64Url(48),
                "keyCheckIv", randomB64Url(12)
        );
        mockMvc.perform(put("/api/vault/meta")
                        .session(session)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(weakIterations)))
                .andExpect(status().isBadRequest());

        // Invalid: 8-byte IV instead of 12-byte AES-GCM IV
        Map<String, Object> shortIv = Map.of(
                "kdfSalt", randomB64Url(16),
                "kdfIterations", 600000,
                "keyCheckBlob", randomB64Url(48),
                "keyCheckIv", randomB64Url(8)
        );
        mockMvc.perform(put("/api/vault/meta")
                        .session(session)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(shortIv)))
                .andExpect(status().isBadRequest());

        // Invalid: unknown field (e.g., masterPassword) rejected by @JsonAnySetter
        Map<String, Object> unknownField = Map.of(
                "kdfSalt", randomB64Url(16),
                "kdfIterations", 600000,
                "keyCheckBlob", randomB64Url(48),
                "keyCheckIv", randomB64Url(12),
                "masterPassword", "should-never-be-sent"
        );
        mockMvc.perform(put("/api/vault/meta")
                        .session(session)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(unknownField)))
                .andExpect(status().isBadRequest());
    }

    @Test
    @DisplayName("3. Full encrypted credential lifecycle, Security Activity events, and cross-user 403 isolation")
    void credentialLifecycleAndCrossUserIsolation() throws Exception {
        MockHttpSession sessionA = registerAndGetSession("User A", "usera.vault@example.edu");
        MockHttpSession sessionB = registerAndGetSession("User B", "userb.vault@example.edu");

        // User A creates an encrypted passkey
        Map<String, Object> createReq = Map.of(
                "rpId", "localhost",
                "credentialId", randomB64Url(32),
                "displayName", "alice@demo.local",
                "nickname", "Work Laptop",
                "encryptedBlob", randomB64Url(192),
                "iv", randomB64Url(12),
                "signCount", 0,
                "deviceLabel", "Chrome Extension"
        );
        MvcResult createRes = mockMvc.perform(post("/api/vault/credentials")
                        .session(sessionA)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(createReq)))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.rpId").value("localhost"))
                .andExpect(jsonPath("$.nickname").value("Work Laptop"))
                .andReturn();

        JsonNode created = objectMapper.readTree(createRes.getResponse().getContentAsString());
        String credUuid = created.get("id").asText();

        // User B sees empty list and gets 403 Forbidden on GET, PUT, DELETE of User A's credential
        mockMvc.perform(get("/api/vault/credentials").session(sessionB))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(0));

        mockMvc.perform(get("/api/vault/credentials/" + credUuid).session(sessionB))
                .andExpect(status().isForbidden());

        mockMvc.perform(put("/api/vault/credentials/" + credUuid)
                        .session(sessionB)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"nickname\":\"Hijacked\"}"))
                .andExpect(status().isForbidden());

        mockMvc.perform(delete("/api/vault/credentials/" + credUuid).session(sessionB))
                .andExpect(status().isForbidden());

        // User A renames nickname + increments signCount + updates lastUsedAt
        String nowIso = Instant.now().toString();
        Map<String, Object> updateReq = Map.of(
                "nickname", "Renamed Key",
                "signCount", 1,
                "lastUsedAt", nowIso
        );
        mockMvc.perform(put("/api/vault/credentials/" + credUuid)
                        .session(sessionA)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(updateReq)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.nickname").value("Renamed Key"))
                .andExpect(jsonPath("$.signCount").value(1));

        // User A records extension activity events
        mockMvc.perform(post("/api/vault/activity")
                        .session(sessionA)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"eventType\":\"VAULT_UNLOCKED\",\"description\":\"Vault unlocked in extension\"}"))
                .andExpect(status().isCreated());

        mockMvc.perform(post("/api/vault/activity")
                        .session(sessionA)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"eventType\":\"DOMAIN_MISMATCH_BLOCKED\",\"description\":\"Blocked 127.0.0.1\"}"))
                .andExpect(status().isCreated());

        // Unsupported event type is rejected
        mockMvc.perform(post("/api/vault/activity")
                        .session(sessionA)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"eventType\":\"ARBITRARY_EVENT\",\"description\":\"Nope\"}"))
                .andExpect(status().isBadRequest());

        // User A deletes the credential
        mockMvc.perform(delete("/api/vault/credentials/" + credUuid).session(sessionA))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.deleted").value(true));

        // Verify all expected Security Activity event types were recorded
        List<String> recordedTypes = securityActivityRepository.findAll()
                .stream()
                .map(SecurityActivity::getEventType)
                .toList();
        assertThat(recordedTypes).contains(
                "VAULT_PASSKEY_CREATED",
                "VAULT_PASSKEY_USED",
                "VAULT_UNLOCKED",
                "DOMAIN_MISMATCH_BLOCKED",
                "VAULT_PASSKEY_DELETED"
        );
    }

    @Test
    @DisplayName("4. Rejects plaintext JSON JWK blobs, unknown fields, and oversized payloads")
    void rejectsPlaintextKeysUnknownFieldsAndOversizedBlobs() throws Exception {
        MockHttpSession session = registerAndGetSession("Hardening User", "hardening@example.edu");

        // Plaintext JSON JWK encoded in Base64URL must be rejected by defense-in-depth check
        String plaintextJwkB64 = Base64.getUrlEncoder().withoutPadding().encodeToString(
                "{\"kty\":\"EC\",\"crv\":\"P-256\",\"d\":\"leaked-private-scalar\"}".getBytes(StandardCharsets.UTF_8)
        );
        Map<String, Object> plaintextReq = Map.of(
                "rpId", "localhost",
                "credentialId", randomB64Url(32),
                "displayName", "leak@demo.local",
                "encryptedBlob", plaintextJwkB64,
                "iv", randomB64Url(12),
                "signCount", 0
        );
        mockMvc.perform(post("/api/vault/credentials")
                        .session(session)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(plaintextReq)))
                .andExpect(status().isBadRequest());

        // Unknown field "privateKeyJwk" must be rejected
        Map<String, Object> unknownFieldReq = Map.of(
                "rpId", "localhost",
                "credentialId", randomB64Url(32),
                "displayName", "unknown@demo.local",
                "encryptedBlob", randomB64Url(128),
                "iv", randomB64Url(12),
                "signCount", 0,
                "privateKeyJwk", "{\"kty\":\"EC\"}"
        );
        mockMvc.perform(post("/api/vault/credentials")
                        .session(session)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(unknownFieldReq)))
                .andExpect(status().isBadRequest());

        // Oversized encryptedBlob (> 16,384 bytes) must be rejected
        Map<String, Object> oversizedReq = Map.of(
                "rpId", "localhost",
                "credentialId", randomB64Url(32),
                "displayName", "huge@demo.local",
                "encryptedBlob", randomB64Url(20000),
                "iv", randomB64Url(12),
                "signCount", 0
        );
        mockMvc.perform(post("/api/vault/credentials")
                        .session(session)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(oversizedReq)))
                .andExpect(status().isBadRequest());
    }
}
