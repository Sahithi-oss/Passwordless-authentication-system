package com.fido2.auth;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fido2.auth.dto.*;
import com.fido2.auth.entity.User;
import com.fido2.auth.repository.PasskeyCredentialRepository;
import com.fido2.auth.repository.SecurityActivityRepository;
import com.fido2.auth.repository.UserRepository;
import com.fido2.auth.repository.VaultCredentialRepository;
import com.fido2.auth.repository.VaultMetaRepository;
import com.fido2.auth.repository.WebsiteCredentialRepository;
import com.fido2.auth.repository.WebsiteVaultRepository;
import com.fido2.auth.service.ChallengeCeremonyStore;
import com.yubico.webauthn.AssertionRequest;
import com.yubico.webauthn.RelyingParty;
import com.yubico.webauthn.StartAssertionOptions;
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

import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/**
 * End-to-End Integration and Cryptographic Verification Test Suite.
 *
 * Covers user registration, BCrypt password hashing, password login, real EC P-256
 * WebAuthn registration and assertion ceremonies, replay/expiration/origin protection,
 * Website Vault CRUD, Chrome Extension hostname matching & phishing-domain rejection,
 * cross-user ownership isolation, Dashboard Summary, and Security Activity.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class PasswordlessAuthIntegrationTest {

    private static final String ALLOWED_ORIGIN = "http://localhost:5173";
    private static final String RP_ID = "localhost";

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

    @Autowired
    private ChallengeCeremonyStore ceremonyStore;

    @Autowired
    private RelyingParty relyingParty;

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

    @Test
    @DisplayName("1. User registration succeeds and 3. Passwords are hashed with BCrypt")
    void userRegistrationSucceedsAndHashesPassword() throws Exception {
        RegisterUserRequest request = new RegisterUserRequest(
                "Ada Lovelace",
                "ada@example.edu",
                "StrongSecret#2026",
                "StrongSecret#2026"
        );

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.authenticated").value(true))
                .andExpect(jsonPath("$.email").value("ada@example.edu"))
                .andExpect(jsonPath("$.displayName").value("Ada Lovelace"));

        User stored = userRepository.findByEmailIgnoreCase("ada@example.edu").orElseThrow();
        assertThat(stored.getPasswordHash()).isNotEqualTo("StrongSecret#2026");
        assertThat(stored.getPasswordHash()).startsWith("$2a$12$");
    }

    @Test
    @DisplayName("2. Duplicate email registration is rejected with HTTP 409 Conflict")
    void duplicateEmailRegistrationIsRejected() throws Exception {
        RegisterUserRequest request = new RegisterUserRequest(
                "Alan Turing",
                "alan@example.edu",
                "EnigmaBreaker!99",
                "EnigmaBreaker!99"
        );

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isCreated());

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.message").value("An account with this email address is already registered"));
    }

    @Test
    @DisplayName("4. Valid password login succeeds and 5. Incorrect password is rejected")
    void passwordLoginSucceedsAndRejectsWrongPassword() throws Exception {
        RegisterUserRequest reg = new RegisterUserRequest(
                "Grace Hopper",
                "grace@example.edu",
                "CobolCompiler$42",
                "CobolCompiler$42"
        );
        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(reg)))
                .andExpect(status().isCreated());

        PasswordLoginRequest validLogin = new PasswordLoginRequest("grace@example.edu", "CobolCompiler$42");
        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(validLogin)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.authenticated").value(true))
                .andExpect(jsonPath("$.authMethod").value("PASSWORD"));

        PasswordLoginRequest wrongLogin = new PasswordLoginRequest("grace@example.edu", "WrongPassword123!");
        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(wrongLogin)))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value("Invalid email address or password"));
    }

    @Test
    @DisplayName("6. Valid WebAuthn registration is accepted and 8. Valid WebAuthn login succeeds")
    void validWebAuthnRegistrationAndLoginSucceeds() throws Exception {
        MockHttpSession session = registerTestUserSession("Nikola Tesla", "nikola@example.edu");

        MvcResult optionsRes = mockMvc.perform(post("/api/auth/register/options")
                        .session(session)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(
                                new WebAuthnRegisterOptionsRequest("nikola@example.edu", "MacBook Touch ID", "platform"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.ceremonyId").isNotEmpty())
                .andExpect(jsonPath("$.publicKey.challenge").isNotEmpty())
                .andReturn();

        JsonNode optionsJson = objectMapper.readTree(optionsRes.getResponse().getContentAsString());
        String regCeremonyId = optionsJson.get("ceremonyId").asText();
        String regChallenge = optionsJson.path("publicKey").path("challenge").asText();
        String userHandleB64 = optionsJson.path("publicKey").path("user").path("id").asText();

        VirtualWebAuthnAuthenticator.EmulatedCredential emulatedCred =
                VirtualWebAuthnAuthenticator.generateCredential(VirtualWebAuthnAuthenticator.fromBase64Url(userHandleB64));

        JsonNode attestationCredential = VirtualWebAuthnAuthenticator.createAttestationResponse(
                emulatedCred,
                regChallenge,
                ALLOWED_ORIGIN,
                RP_ID,
                1
        );

        WebAuthnRegisterVerifyRequest verifyRegReq = new WebAuthnRegisterVerifyRequest(
                regCeremonyId,
                "MacBook Touch ID",
                attestationCredential
        );

        mockMvc.perform(post("/api/auth/register/verify")
                        .session(session)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(verifyRegReq)))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.verified").value(true))
                .andExpect(jsonPath("$.credential.displayName").value("MacBook Touch ID"));

        MockHttpSession loginSession = new MockHttpSession();
        MvcResult loginOptionsRes = mockMvc.perform(post("/api/auth/login/options")
                        .session(loginSession)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new WebAuthnLoginOptionsRequest("nikola@example.edu"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.ceremonyId").isNotEmpty())
                .andReturn();

        JsonNode loginOptionsJson = objectMapper.readTree(loginOptionsRes.getResponse().getContentAsString());
        String loginCeremonyId = loginOptionsJson.get("ceremonyId").asText();
        String loginChallenge = loginOptionsJson.path("publicKey").path("challenge").asText();

        JsonNode assertionCredential = VirtualWebAuthnAuthenticator.createAssertionResponse(
                emulatedCred,
                loginChallenge,
                ALLOWED_ORIGIN,
                RP_ID,
                2,
                false
        );

        WebAuthnLoginVerifyRequest verifyLoginReq = new WebAuthnLoginVerifyRequest(loginCeremonyId, assertionCredential);

        mockMvc.perform(post("/api/auth/login/verify")
                        .session(loginSession)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(verifyLoginReq)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.authenticated").value(true))
                .andExpect(jsonPath("$.authMethod").value("FIDO2_PASSKEY"))
                .andExpect(jsonPath("$.email").value("nikola@example.edu"));
    }

    @Test
    @DisplayName("7. Invalid registration response (tampered challenge) is rejected")
    void invalidRegistrationResponseIsRejected() throws Exception {
        MockHttpSession session = registerTestUserSession("Marie Curie", "marie@example.edu");

        MvcResult optionsRes = mockMvc.perform(post("/api/auth/register/options")
                        .session(session)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(
                                new WebAuthnRegisterOptionsRequest("marie@example.edu", "YubiKey 5", "cross-platform"))))
                .andExpect(status().isOk())
                .andReturn();

        JsonNode optionsJson = objectMapper.readTree(optionsRes.getResponse().getContentAsString());
        String ceremonyId = optionsJson.get("ceremonyId").asText();
        String userHandleB64 = optionsJson.path("publicKey").path("user").path("id").asText();

        VirtualWebAuthnAuthenticator.EmulatedCredential cred =
                VirtualWebAuthnAuthenticator.generateCredential(VirtualWebAuthnAuthenticator.fromBase64Url(userHandleB64));

        String wrongChallenge = VirtualWebAuthnAuthenticator.base64Url(new byte[]{1, 2, 3, 4, 5, 6, 7, 8});
        JsonNode tamperedAttestation = VirtualWebAuthnAuthenticator.createAttestationResponse(
                cred,
                wrongChallenge,
                ALLOWED_ORIGIN,
                RP_ID,
                1
        );

        WebAuthnRegisterVerifyRequest verifyReq = new WebAuthnRegisterVerifyRequest(
                ceremonyId,
                "YubiKey 5",
                tamperedAttestation
        );

        mockMvc.perform(post("/api/auth/register/verify")
                        .session(session)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(verifyReq)))
                .andExpect(status().isBadRequest());
    }

    @Test
    @DisplayName("9. Invalid cryptographic assertion signature is rejected")
    void invalidAssertionSignatureIsRejected() throws Exception {
        MockHttpSession session = registerTestUserSession("Claude Shannon", "claude@example.edu");
        VirtualWebAuthnAuthenticator.EmulatedCredential cred = enrollPasskeyForUser(session, "claude@example.edu", "Shannon Key");

        MockHttpSession loginSession = new MockHttpSession();
        MvcResult loginOptionsRes = mockMvc.perform(post("/api/auth/login/options")
                        .session(loginSession)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new WebAuthnLoginOptionsRequest("claude@example.edu"))))
                .andExpect(status().isOk())
                .andReturn();

        JsonNode loginOptionsJson = objectMapper.readTree(loginOptionsRes.getResponse().getContentAsString());
        String ceremonyId = loginOptionsJson.get("ceremonyId").asText();
        String challenge = loginOptionsJson.path("publicKey").path("challenge").asText();

        JsonNode corruptedAssertion = VirtualWebAuthnAuthenticator.createAssertionResponse(
                cred,
                challenge,
                ALLOWED_ORIGIN,
                RP_ID,
                2,
                true
        );

        mockMvc.perform(post("/api/auth/login/verify")
                        .session(loginSession)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new WebAuthnLoginVerifyRequest(ceremonyId, corruptedAssertion))))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("10. Expired challenge is rejected and 11. Reused challenge is rejected (Replay Protection)")
    void expiredAndReusedChallengesAreRejected() throws Exception {
        MockHttpSession session = registerTestUserSession("Diffie Hellman", "diffie@example.edu");
        VirtualWebAuthnAuthenticator.EmulatedCredential cred = enrollPasskeyForUser(session, "diffie@example.edu", "DH Security Key");

        MockHttpSession expiredSession = new MockHttpSession();
        AssertionRequest assertionRequest = relyingParty.startAssertion(
                StartAssertionOptions.builder().username("diffie@example.edu").build()
        );
        String expiredCeremonyId = ceremonyStore.storeAuthenticationCeremony(
                "diffie@example.edu",
                expiredSession.getId(),
                assertionRequest,
                Instant.now().minusSeconds(10)
        );
        String expiredChallenge = assertionRequest.getPublicKeyCredentialRequestOptions().getChallenge().getBase64Url();

        JsonNode expiredAssertion = VirtualWebAuthnAuthenticator.createAssertionResponse(
                cred,
                expiredChallenge,
                ALLOWED_ORIGIN,
                RP_ID,
                2,
                false
        );

        mockMvc.perform(post("/api/auth/login/verify")
                        .session(expiredSession)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new WebAuthnLoginVerifyRequest(expiredCeremonyId, expiredAssertion))))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value("WebAuthn authentication challenge has expired. Please try again."));

        MockHttpSession replaySession = new MockHttpSession();
        MvcResult loginOptionsRes = mockMvc.perform(post("/api/auth/login/options")
                        .session(replaySession)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new WebAuthnLoginOptionsRequest("diffie@example.edu"))))
                .andExpect(status().isOk())
                .andReturn();

        JsonNode loginOptionsJson = objectMapper.readTree(loginOptionsRes.getResponse().getContentAsString());
        String ceremonyId = loginOptionsJson.get("ceremonyId").asText();
        String challenge = loginOptionsJson.path("publicKey").path("challenge").asText();

        JsonNode validAssertion = VirtualWebAuthnAuthenticator.createAssertionResponse(
                cred,
                challenge,
                ALLOWED_ORIGIN,
                RP_ID,
                3,
                false
        );

        mockMvc.perform(post("/api/auth/login/verify")
                        .session(replaySession)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new WebAuthnLoginVerifyRequest(ceremonyId, validAssertion))))
                .andExpect(status().isOk());

        mockMvc.perform(post("/api/auth/login/verify")
                        .session(replaySession)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new WebAuthnLoginVerifyRequest(ceremonyId, validAssertion))))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value("Invalid, unknown, or already-used WebAuthn authentication challenge"));
    }

    @Test
    @DisplayName("12. Wrong origin is rejected (Phishing Resistance)")
    void wrongOriginIsRejected() throws Exception {
        MockHttpSession session = registerTestUserSession("Ronald Rivest", "rivest@example.edu");
        VirtualWebAuthnAuthenticator.EmulatedCredential cred = enrollPasskeyForUser(session, "rivest@example.edu", "RSA Key");

        MockHttpSession loginSession = new MockHttpSession();
        MvcResult loginOptionsRes = mockMvc.perform(post("/api/auth/login/options")
                        .session(loginSession)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new WebAuthnLoginOptionsRequest("rivest@example.edu"))))
                .andExpect(status().isOk())
                .andReturn();

        JsonNode loginOptionsJson = objectMapper.readTree(loginOptionsRes.getResponse().getContentAsString());
        String ceremonyId = loginOptionsJson.get("ceremonyId").asText();
        String challenge = loginOptionsJson.path("publicKey").path("challenge").asText();

        JsonNode phishingAssertion = VirtualWebAuthnAuthenticator.createAssertionResponse(
                cred,
                challenge,
                "https://evil-phishing.example.com",
                RP_ID,
                2,
                false
        );

        mockMvc.perform(post("/api/auth/login/verify")
                        .session(loginSession)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new WebAuthnLoginVerifyRequest(ceremonyId, phishingAssertion))))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("13. Unauthorized credential deletion is rejected and authorized deletion succeeds")
    void unauthorizedCredentialDeletionIsRejected() throws Exception {
        MockHttpSession aliceSession = registerTestUserSession("Alice Crypto", "alice@example.edu");
        enrollPasskeyForUser(aliceSession, "alice@example.edu", "Alice Passkey");

        MvcResult listRes = mockMvc.perform(get("/api/credentials").session(aliceSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(1))
                .andReturn();

        String aliceCredId = objectMapper.readTree(listRes.getResponse().getContentAsString()).get(0).get("id").asText();

        MockHttpSession bobSession = registerTestUserSession("Bob Attacker", "bob@example.edu");

        mockMvc.perform(delete("/api/credentials/" + aliceCredId).session(bobSession))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value("You are not authorized to delete this credential"));

        mockMvc.perform(delete("/api/credentials/" + aliceCredId).session(aliceSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.deleted").value(true));
    }

    @Test
    @DisplayName("14. Logout invalidates the authenticated session")
    void logoutInvalidatesSession() throws Exception {
        MockHttpSession session = registerTestUserSession("Adi Shamir", "shamir@example.edu");

        mockMvc.perform(get("/api/auth/me").session(session))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.authenticated").value(true));

        mockMvc.perform(post("/api/auth/logout").session(session))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.authenticated").value(false));

        mockMvc.perform(get("/api/auth/me").session(session))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("15. Website Vault CRUD, Extension Hostname Matching & Phishing-Domain Rejection, Ownership Isolation, Summary & Activity")
    void websiteVaultCrudExtensionMatchingOwnershipSummaryAndActivity() throws Exception {
        MockHttpSession aliceSession = registerTestUserSession("Sahithi Gunturu", "sahithi.vault@example.edu");
        enrollPasskeyForUser(aliceSession, "sahithi.vault@example.edu", "Sahithi Laptop Key");

        // Add Gmail account (initially Not configured)
        WebsiteVaultRequest gmailReq = new WebsiteVaultRequest(
                "Gmail",
                "https://accounts.google.com",
                "google.com",
                "sahithi@gmail.com",
                "Social Media",
                "Not configured",
                null
        );
        MvcResult createGmailRes = mockMvc.perform(post("/api/websites")
                        .session(aliceSession)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(gmailReq)))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.websiteName").value("Gmail"))
                .andExpect(jsonPath("$.allowedDomain").value("google.com"))
                .andExpect(jsonPath("$.passkeyStatus").value("Not configured"))
                .andExpect(jsonPath("$.securitySettingsUrl").value("https://myaccount.google.com/signinoptions/passkeys"))
                .andReturn();

        String gmailId = objectMapper.readTree(createGmailRes.getResponse().getContentAsString()).get("id").asText();

        // Add GitHub account (User reported enabled)
        WebsiteVaultRequest githubReq = new WebsiteVaultRequest(
                "GitHub",
                "https://github.com",
                "github.com",
                "sahithi@crypto.edu",
                "Work",
                "User reported enabled",
                null
        );
        mockMvc.perform(post("/api/websites")
                        .session(aliceSession)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(githubReq)))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.securitySettingsUrl").value("https://github.com/settings/passkeys"));

        // Extension hostname matching: accounts.google.com matches Gmail
        mockMvc.perform(get("/api/websites/match").param("hostname", "accounts.google.com").session(aliceSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(1))
                .andExpect(jsonPath("$[0].websiteName").value("Gmail"));

        // Phishing domain evil-google.com MUST NOT match google.com
        mockMvc.perform(get("/api/websites/match").param("hostname", "evil-google.com").session(aliceSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(0));

        // Update Gmail status to User reported enabled
        mockMvc.perform(patch("/api/websites/" + gmailId + "/status")
                        .session(aliceSession)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("passkeyStatus", "User reported enabled"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.passkeyStatus").value("User reported enabled"));

        // Check Dashboard Summary (neither Gmail nor GitHub has a genuinely registered AegisKey credential)
        mockMvc.perform(get("/api/dashboard/summary").session(aliceSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalWebsitesSaved").value(2))
                .andExpect(jsonPath("$.totalAegisKeyPasskeysRegistered").value(1))
                .andExpect(jsonPath("$.websitesPasskeyEnabled").value(0))
                .andExpect(jsonPath("$.websitesNeedingPasskeySetup").value(2));

        // Edit Gmail entry details
        WebsiteVaultRequest updateGmailReq = new WebsiteVaultRequest(
                "Google Workspace",
                "https://accounts.google.com",
                "google.com",
                "sahithi.work@gmail.com",
                "Work",
                "User reported enabled",
                null
        );
        mockMvc.perform(put("/api/websites/" + gmailId)
                        .session(aliceSession)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(updateGmailReq)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.websiteName").value("Google Workspace"))
                .andExpect(jsonPath("$.email").value("sahithi.work@gmail.com"));

        // Verify another user (Bob) cannot read, update, patch status, or delete Alice's Website Vault entry
        MockHttpSession bobSession = registerTestUserSession("Bob Intruder", "bob.intruder@example.edu");

        mockMvc.perform(get("/api/websites/" + gmailId).session(bobSession))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(put("/api/websites/" + gmailId)
                        .session(bobSession)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(updateGmailReq)))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(patch("/api/websites/" + gmailId + "/status")
                        .session(bobSession)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("passkeyStatus", "Not configured"))))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(delete("/api/websites/" + gmailId).session(bobSession))
                .andExpect(status().isUnauthorized());

        // Alice deletes her Gmail entry
        mockMvc.perform(delete("/api/websites/" + gmailId).session(aliceSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.deleted").value(true));

        // Check Security Activity Log for Alice
        mockMvc.perform(get("/api/security/activity").session(aliceSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].eventType").value("VAULT_ENTRY_DELETED"));
    }

    @Test
    @DisplayName("16. Website-Specific Credential Lifecycle: Demo RP (localhost:8081) supported, Gmail/GitHub Integration Not Supported, Spoofed Domain Rejection")
    void websiteSpecificPasskeyLifecycleVerification() throws Exception {
        MockHttpSession session = registerTestUserSession("Vault Lifecycle User", "lifecycle.user@example.edu");

        // 1. Add Demo Relying Party over HTTP (localhost:8081) -> supported, starts Not Registered
        WebsiteVaultRequest demoReq = new WebsiteVaultRequest(
                "Demo Relying Party", "http://localhost:8081", "localhost", "alice@demo.local", "Work", null, null);
        MvcResult demoRes = mockMvc.perform(post("/api/websites")
                        .session(session)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(demoReq)))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.credentialStatus").value("Not Registered"))
                .andExpect(jsonPath("$.providerSupportsPasskeys").value(true))
                .andExpect(jsonPath("$.securitySettingsUrl").value("http://localhost:8081"))
                .andReturn();
        String demoId = objectMapper.readTree(demoRes.getResponse().getContentAsString()).get("id").asText();

        // 2. Duplicate (same domain + same email) must be rejected with 409 Conflict
        mockMvc.perform(post("/api/websites")
                        .session(session)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(demoReq)))
                .andExpect(status().isConflict());

        // 3. Multiple accounts for the same website (second localhost account) must succeed
        WebsiteVaultRequest demoSecondReq = new WebsiteVaultRequest(
                "Demo RP Bob", "http://localhost:8081", "localhost", "bob@demo.local", "Work", null, null);
        mockMvc.perform(post("/api/websites")
                        .session(session)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(demoSecondReq)))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.credentialStatus").value("Not Registered"));

        // 4. Real sites like Gmail and GitHub remain Integration Not Supported
        WebsiteVaultRequest gmailReq = new WebsiteVaultRequest(
                "Gmail", "https://accounts.google.com", "google.com", "user@gmail.com", "Social Media", null, null);
        MvcResult gmailRes = mockMvc.perform(post("/api/websites")
                        .session(session)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(gmailReq)))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.credentialStatus").value("Integration Not Supported"))
                .andExpect(jsonPath("$.providerSupportsPasskeys").value(false))
                .andReturn();
        String gmailId = objectMapper.readTree(gmailRes.getResponse().getContentAsString()).get("id").asText();

        // 5. Initiate passkey registration on Demo RP -> Registration Pending; on Gmail -> Integration Not Supported
        mockMvc.perform(post("/api/websites/" + demoId + "/credential/initiate").session(session))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.credentialStatus").value("Registration Pending"));

        mockMvc.perform(post("/api/websites/" + gmailId + "/credential/initiate").session(session))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.credentialStatus").value("Integration Not Supported"));

        // 6. Spoofed phishing domain MUST NOT update Demo RP credential
        Map<String, Object> spoofedEvent = Map.of(
                "eventType", "REGISTER_SUCCESS",
                "websiteVaultId", demoId,
                "origin", "https://evil-localhost.com",
                "rpId", "evil-localhost.com",
                "credentialId", "fake-cred-id"
        );
        mockMvc.perform(post("/api/websites/credential-event")
                        .session(session)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(spoofedEvent)))
                .andExpect(status().isUnauthorized());

        // 7. Genuine RP registration event from http://localhost:8081 transitions Demo RP to Registered
        Map<String, Object> genuineRegEvent = Map.of(
                "eventType", "REGISTER_SUCCESS",
                "websiteVaultId", demoId,
                "origin", "http://localhost:8081",
                "rpId", "localhost",
                "credentialId", "real-demo-rp-public-cred-id-12345",
                "transports", List.of("internal", "hybrid")
        );
        mockMvc.perform(post("/api/websites/credential-event")
                        .session(session)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(genuineRegEvent)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].id").value(demoId))
                .andExpect(jsonPath("$[0].credentialStatus").value("Registered"))
                .andExpect(jsonPath("$[0].credentialIdRef").value("real-demo-rp-public-cred-id-12345"))
                .andExpect(jsonPath("$[0].rpId").value("localhost"));

        // 8. Genuine RP authentication event updates lastUsedAt and status to Authentication Available
        Map<String, Object> genuineAuthEvent = Map.of(
                "eventType", "AUTH_SUCCESS",
                "websiteVaultId", demoId,
                "origin", "http://localhost:8081",
                "rpId", "localhost",
                "credentialId", "real-demo-rp-public-cred-id-12345"
        );
        mockMvc.perform(post("/api/websites/credential-event")
                        .session(session)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(genuineAuthEvent)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].credentialStatus").value("Authentication Available"))
                .andExpect(jsonPath("$[0].lastUsedAt").isNotEmpty());
    }

    @Test
    @DisplayName("17. Zero-Knowledge Vault API: Ownership Isolation, Ciphertext-Only Enforcement, Unknown Field Rejection, and Plaintext Key Rejection")
    void zeroKnowledgeVaultOwnershipAndCiphertextOnlyTests() throws Exception {
        MockHttpSession aliceSession = registerTestUserSession("Alice Vault", "alice.vault@example.edu");
        MockHttpSession bobSession = registerTestUserSession("Bob Vault", "bob.vault@example.edu");

        // 1. Unknown field (masterPassword) MUST be rejected with 400 Bad Request
        Map<String, Object> badMetaWithPassword = Map.of(
                "kdfSalt", "MTIzNDU2Nzg5MDEyMzQ1Ng",
                "kdfIterations", 600000,
                "keyCheckBlob", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "keyCheckIv", "MTIzNDU2Nzg5MDEy",
                "masterPassword", "NeverSendThisToServer!"
        );
        mockMvc.perform(put("/api/vault/meta")
                        .session(aliceSession)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(badMetaWithPassword)))
                .andExpect(status().isBadRequest());

        // 2. Valid zero-knowledge vault meta succeeds
        Map<String, Object> validMeta = Map.of(
                "kdfSalt", "MTIzNDU2Nzg5MDEyMzQ1Ng",
                "kdfIterations", 600000,
                "keyCheckBlob", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "keyCheckIv", "MTIzNDU2Nzg5MDEy"
        );
        mockMvc.perform(put("/api/vault/meta")
                        .session(aliceSession)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(validMeta)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.initialized").value(true))
                .andExpect(jsonPath("$.kdfIterations").value(600000));

        // 3. Unknown plaintext field (privateKeyJwk) MUST be rejected with 400 Bad Request
        Map<String, Object> badCredUnknownField = Map.of(
                "rpId", "localhost",
                "credentialId", "cred-id-1234567890abcdef",
                "displayName", "alice@demo.local",
                "encryptedBlob", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "iv", "MTIzNDU2Nzg5MDEy",
                "privateKeyJwk", Map.of("kty", "EC", "d", "secret")
        );
        mockMvc.perform(post("/api/vault/credentials")
                        .session(aliceSession)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(badCredUnknownField)))
                .andExpect(status().isBadRequest());

        // 4. Base64URL-encoded plaintext JWK inside encryptedBlob MUST be rejected with 400 Bad Request
        String plaintextJwkB64 = java.util.Base64.getUrlEncoder().withoutPadding()
                .encodeToString("{\"kty\":\"EC\",\"d\":\"secret-key\"}".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        Map<String, Object> badCredPlaintextBlob = Map.of(
                "rpId", "localhost",
                "credentialId", "cred-id-plaintext-attempt-1",
                "displayName", "alice@demo.local",
                "encryptedBlob", plaintextJwkB64,
                "iv", "MTIzNDU2Nzg5MDEy"
        );
        mockMvc.perform(post("/api/vault/credentials")
                        .session(aliceSession)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(badCredPlaintextBlob)))
                .andExpect(status().isBadRequest());

        // 5. Valid AES-256-GCM ciphertext credential creation succeeds and never returns private key fields
        Map<String, Object> validCred = Map.of(
                "rpId", "localhost",
                "credentialId", "cred-id-valid-ciphertext-01",
                "displayName", "alice@demo.local",
                "nickname", "Alice Demo Key",
                "encryptedBlob", "9s8d7f6g5h4j3k2l1m0n9o8p7q6r5s4t",
                "iv", "MTIzNDU2Nzg5MDEy",
                "signCount", 0,
                "deviceLabel", "Chrome Extension"
        );
        MvcResult createdRes = mockMvc.perform(post("/api/vault/credentials")
                        .session(aliceSession)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(validCred)))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.rpId").value("localhost"))
                .andExpect(jsonPath("$.encryptedBlob").value("9s8d7f6g5h4j3k2l1m0n9o8p7q6r5s4t"))
                .andExpect(jsonPath("$.privateKeyJwk").doesNotExist())
                .andExpect(jsonPath("$.masterPassword").doesNotExist())
                .andReturn();
        String aliceCredUuid = objectMapper.readTree(createdRes.getResponse().getContentAsString()).get("id").asText();

        // 6. Strict cross-user ownership checks: Bob cannot list, get, update, or delete Alice's credential
        mockMvc.perform(get("/api/vault/credentials").session(bobSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(0));

        mockMvc.perform(get("/api/vault/credentials/" + aliceCredUuid).session(bobSession))
                .andExpect(status().isForbidden());

        mockMvc.perform(put("/api/vault/credentials/" + aliceCredUuid)
                        .session(bobSession)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("nickname", "Hacked"))))
                .andExpect(status().isForbidden());

        mockMvc.perform(delete("/api/vault/credentials/" + aliceCredUuid).session(bobSession))
                .andExpect(status().isForbidden());

        // 7. Alice can update signCount & nickname and delete her own credential
        mockMvc.perform(put("/api/vault/credentials/" + aliceCredUuid)
                        .session(aliceSession)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("nickname", "Renamed Key", "signCount", 2))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.nickname").value("Renamed Key"))
                .andExpect(jsonPath("$.signCount").value(2));

        mockMvc.perform(delete("/api/vault/credentials/" + aliceCredUuid).session(aliceSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.deleted").value(true));
    }

    private MockHttpSession registerTestUserSession(String displayName, String email) throws Exception {
        MockHttpSession session = new MockHttpSession();
        RegisterUserRequest request = new RegisterUserRequest(displayName, email, "ValidPass#2026", "ValidPass#2026");
        mockMvc.perform(post("/api/auth/register")
                        .session(session)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isCreated());
        return session;
    }

    private VirtualWebAuthnAuthenticator.EmulatedCredential enrollPasskeyForUser(
            MockHttpSession session,
            String email,
            String keyName) throws Exception {

        MvcResult optionsRes = mockMvc.perform(post("/api/auth/register/options")
                        .session(session)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(
                                new WebAuthnRegisterOptionsRequest(email, keyName, "platform"))))
                .andExpect(status().isOk())
                .andReturn();

        JsonNode optionsJson = objectMapper.readTree(optionsRes.getResponse().getContentAsString());
        String ceremonyId = optionsJson.get("ceremonyId").asText();
        String challenge = optionsJson.path("publicKey").path("challenge").asText();
        String userHandleB64 = optionsJson.path("publicKey").path("user").path("id").asText();

        VirtualWebAuthnAuthenticator.EmulatedCredential cred =
                VirtualWebAuthnAuthenticator.generateCredential(VirtualWebAuthnAuthenticator.fromBase64Url(userHandleB64));

        JsonNode attestation = VirtualWebAuthnAuthenticator.createAttestationResponse(
                cred,
                challenge,
                ALLOWED_ORIGIN,
                RP_ID,
                1
        );

        mockMvc.perform(post("/api/auth/register/verify")
                        .session(session)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(
                                new WebAuthnRegisterVerifyRequest(ceremonyId, keyName, attestation))))
                .andExpect(status().isCreated());

        return cred;
    }
}
