package com.fido2.auth.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fido2.auth.config.WebAuthnProperties;
import com.fido2.auth.dto.CredentialDto;
import com.fido2.auth.dto.WebAuthnLoginVerifyRequest;
import com.fido2.auth.dto.WebAuthnRegisterOptionsRequest;
import com.fido2.auth.dto.WebAuthnRegisterVerifyRequest;
import com.fido2.auth.entity.PasskeyCredential;
import com.fido2.auth.entity.User;
import com.fido2.auth.exception.BadRequestException;
import com.fido2.auth.exception.DuplicateResourceException;
import com.fido2.auth.exception.ResourceNotFoundException;
import com.fido2.auth.exception.UnauthorizedException;
import com.fido2.auth.repository.PasskeyCredentialRepository;
import com.fido2.auth.repository.UserRepository;
import com.fido2.auth.security.AuthenticatedSessionUser;
import com.yubico.webauthn.*;
import com.yubico.webauthn.data.*;
import com.yubico.webauthn.data.exception.Base64UrlException;
import com.yubico.webauthn.exception.AssertionFailedException;
import com.yubico.webauthn.exception.RegistrationFailedException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.io.IOException;
import java.time.Instant;
import java.util.*;
import java.util.stream.Collectors;

/**
 * Core FIDO2 / WebAuthn service delegating cryptographic verification of attestation
 * and assertion ceremonies to Yubico's java-webauthn-server RelyingParty.
 */
@Service
public class WebAuthnService {

    private static final Logger log = LoggerFactory.getLogger(WebAuthnService.class);

    private final RelyingParty relyingParty;
    private final WebAuthnProperties webAuthnProperties;
    private final ChallengeCeremonyStore ceremonyStore;
    private final UserRepository userRepository;
    private final PasskeyCredentialRepository credentialRepository;
    private final UserService userService;
    private final ObjectMapper objectMapper;
    private final SecurityActivityService securityActivityService;

    public WebAuthnService(
            RelyingParty relyingParty,
            WebAuthnProperties webAuthnProperties,
            ChallengeCeremonyStore ceremonyStore,
            UserRepository userRepository,
            PasskeyCredentialRepository credentialRepository,
            UserService userService,
            ObjectMapper objectMapper) {
        this(
                relyingParty,
                webAuthnProperties,
                ceremonyStore,
                userRepository,
                credentialRepository,
                userService,
                objectMapper,
                null
        );
    }

    @Autowired
    public WebAuthnService(
            RelyingParty relyingParty,
            WebAuthnProperties webAuthnProperties,
            ChallengeCeremonyStore ceremonyStore,
            UserRepository userRepository,
            PasskeyCredentialRepository credentialRepository,
            UserService userService,
            ObjectMapper objectMapper,
            SecurityActivityService securityActivityService) {
        this.relyingParty = relyingParty;
        this.webAuthnProperties = webAuthnProperties;
        this.ceremonyStore = ceremonyStore;
        this.userRepository = userRepository;
        this.credentialRepository = credentialRepository;
        this.userService = userService;
        this.objectMapper = objectMapper;
        this.securityActivityService = securityActivityService;
    }

    /**
     * Generates W3C WebAuthn PublicKeyCredentialCreationOptions for registering a new passkey.
     */
    @Transactional
    public Map<String, Object> startRegistration(
            WebAuthnRegisterOptionsRequest request,
            AuthenticatedSessionUser sessionUser,
            String sessionId) {

        User targetUser;
        if (sessionUser != null) {
            targetUser = userService.findById(sessionUser.getUserId());
            if (request != null && request.getEmail() != null && !request.getEmail().isBlank()
                    && !targetUser.getEmail().equalsIgnoreCase(request.getEmail().trim())) {
                throw new UnauthorizedException("Cannot register a passkey for a different user account");
            }
        } else if (request != null && request.getEmail() != null && !request.getEmail().isBlank()) {
            targetUser = userService.findByEmail(request.getEmail());
        } else {
            throw new UnauthorizedException("Please log in or specify the account email to register a passkey");
        }

        // Normalize user_handle in case a manually inserted SQL record contained base64 '=' padding
        String cleanHandle = sanitizeBase64Url(targetUser.getUserHandle());
        if (!cleanHandle.equals(targetUser.getUserHandle())) {
            targetUser.setUserHandle(cleanHandle);
            targetUser = userRepository.save(targetUser);
        }

        ByteArray userHandleBytes;
        try {
            userHandleBytes = ByteArray.fromBase64Url(targetUser.getUserHandle());
        } catch (Base64UrlException e) {
            throw new BadRequestException("Invalid user handle encoding");
        }

        UserIdentity userIdentity = UserIdentity.builder()
                .name(targetUser.getEmail())
                .displayName(targetUser.getDisplayName())
                .id(userHandleBytes)
                .build();

        AuthenticatorSelectionCriteria.AuthenticatorSelectionCriteriaBuilder selectionBuilder =
                AuthenticatorSelectionCriteria.builder()
                        .residentKey(ResidentKeyRequirement.PREFERRED)
                        .userVerification(UserVerificationRequirement.PREFERRED);

        if (request != null && request.getAuthenticatorAttachment() != null) {
            String attachment = request.getAuthenticatorAttachment().trim().toLowerCase(Locale.ROOT);
            if ("platform".equals(attachment)) {
                selectionBuilder.authenticatorAttachment(AuthenticatorAttachment.PLATFORM);
            } else if ("cross-platform".equals(attachment)) {
                selectionBuilder.authenticatorAttachment(AuthenticatorAttachment.CROSS_PLATFORM);
            }
        }

        StartRegistrationOptions startOptions = StartRegistrationOptions.builder()
                .user(userIdentity)
                .authenticatorSelection(selectionBuilder.build())
                .timeout(webAuthnProperties.getChallengeTtlSeconds() * 1000L)
                .build();

        PublicKeyCredentialCreationOptions creationOptions = relyingParty.startRegistration(startOptions);

        String defaultCredentialName = (request != null && request.getCredentialName() != null && !request.getCredentialName().isBlank())
                ? request.getCredentialName().trim()
                : "Passkey #" + (credentialRepository.countByUserId(targetUser.getId()) + 1);

        String ceremonyId = ceremonyStore.storeRegistrationCeremony(
                targetUser.getId(),
                targetUser.getEmail(),
                defaultCredentialName,
                sessionId,
                creationOptions
        );

        try {
            JsonNode credentialsCreateNode = objectMapper.readTree(creationOptions.toCredentialsCreateJson());
            JsonNode publicKeyNode = credentialsCreateNode.has("publicKey")
                    ? credentialsCreateNode.get("publicKey")
                    : credentialsCreateNode;

            Map<String, Object> response = new LinkedHashMap<>();
            response.put("ceremonyId", ceremonyId);
            response.put("rpId", webAuthnProperties.getRpId());
            response.put("expiresInSeconds", webAuthnProperties.getChallengeTtlSeconds());
            response.put("publicKey", publicKeyNode);
            log.info("SECURITY_EVENT: Issued WebAuthn registration challenge [userId={}, ceremonyId={}]",
                    targetUser.getId(), ceremonyId);
            return response;
        } catch (IOException e) {
            throw new BadRequestException("Failed to serialize WebAuthn registration options");
        }
    }

    /**
     * Verifies the authenticator's attestation response using Yubico java-webauthn-server
     * and persists the verified public key credential.
     */
    @Transactional
    public RegistrationVerificationOutcome finishRegistration(
            WebAuthnRegisterVerifyRequest request,
            AuthenticatedSessionUser sessionUser,
            String sessionId) {

        long startNanos = System.nanoTime();
        ChallengeCeremonyStore.RegistrationCeremony ceremony =
                ceremonyStore.consumeRegistrationCeremony(request.getCeremonyId(), sessionId);

        if (sessionUser != null && !sessionUser.getUserId().equals(ceremony.userId())) {
            throw new UnauthorizedException("Ceremony user mismatch with authenticated session");
        }

        User user = userService.findById(ceremony.userId());

        String credentialJson = normalizeCredentialJson(request.getCredential());

        PublicKeyCredential<AuthenticatorAttestationResponse, ClientRegistrationExtensionOutputs> pkc;
        try {
            pkc = PublicKeyCredential.parseRegistrationResponseJson(credentialJson);
        } catch (IOException e) {
            throw new BadRequestException("Invalid WebAuthn registration response structure: " + e.getMessage());
        }

        FinishRegistrationOptions finishOptions = FinishRegistrationOptions.builder()
                .request(ceremony.options())
                .response(pkc)
                .build();

        RegistrationResult result;
        try {
            result = relyingParty.finishRegistration(finishOptions);
        } catch (RegistrationFailedException e) {
            log.warn("SECURITY_EVENT: WebAuthn registration verification failed [userId={}, reason={}]",
                    user.getId(), e.getMessage());
            throw new BadRequestException("WebAuthn registration verification failed: " + e.getMessage());
        }

        String credentialIdBase64Url = result.getKeyId().getId().getBase64Url();
        if (credentialRepository.existsByCredentialId(credentialIdBase64Url)) {
            throw new DuplicateResourceException("This passkey credential is already registered");
        }

        String publicKeyCoseBase64Url = result.getPublicKeyCose().getBase64Url();
        long signatureCounter = result.getSignatureCount();

        String transportsCsv = result.getKeyId().getTransports()
                .map(set -> set.stream().map(AuthenticatorTransport::getId).collect(Collectors.joining(",")))
                .orElse("internal,hybrid");

        AuthenticatorDataFlags flags = pkc.getResponse().getParsedAuthenticatorData().getFlags();
        String aaguid = pkc.getResponse().getParsedAuthenticatorData()
                .getAttestedCredentialData()
                .map(acd -> acd.getAaguid().getHex())
                .orElse("00000000000000000000000000000000");

        String chosenName = (request.getCredentialName() != null && !request.getCredentialName().isBlank())
                ? request.getCredentialName().trim()
                : ceremony.credentialName();

        PasskeyCredential credential = new PasskeyCredential();
        credential.setId(UUID.randomUUID());
        credential.setUser(user);
        credential.setCredentialId(credentialIdBase64Url);
        credential.setPublicKey(publicKeyCoseBase64Url);
        credential.setSignatureCounter(signatureCounter);
        credential.setTransports(transportsCsv);
        credential.setBackupEligible(flags.BE);
        credential.setBackupState(flags.BS);
        credential.setUvInitialized(flags.UV);
        credential.setAaguid(aaguid);
        credential.setDisplayName(chosenName);
        credential.setCreatedAt(Instant.now());
        credential.setLastUsedAt(Instant.now());

        PasskeyCredential saved = credentialRepository.save(credential);
        double elapsedMs = Math.round(((System.nanoTime() - startNanos) / 1_000_000.0) * 100.0) / 100.0;

        if (securityActivityService != null) {
            securityActivityService.recordEvent(
                    user,
                    "PASSKEY_REGISTERED",
                    "Registered AegisKey passkey \"" + saved.getDisplayName() + "\""
            );
        }

        log.info("SECURITY_EVENT: Registered new WebAuthn passkey [userId={}, credentialId={}, verifyMs={}]",
                user.getId(), saved.getId(), elapsedMs);

        return new RegistrationVerificationOutcome(user, toDto(saved), elapsedMs);
    }

    /**
     * Generates W3C WebAuthn PublicKeyCredentialRequestOptions for passkey sign-in.
     * Supports both account-scoped and discoverable (usernameless) passkey ceremonies.
     */
    @Transactional(readOnly = true)
    public Map<String, Object> startAuthentication(String email, String sessionId) {
        StartAssertionOptions.StartAssertionOptionsBuilder builder = StartAssertionOptions.builder()
                .userVerification(UserVerificationRequirement.PREFERRED)
                .timeout(webAuthnProperties.getChallengeTtlSeconds() * 1000L);

        String normalizedEmail = null;
        if (email != null && !email.isBlank()) {
            normalizedEmail = UserService.normalizeEmail(email);
            User user = userService.findByEmail(normalizedEmail);
            long count = credentialRepository.countByUserId(user.getId());
            if (count == 0) {
                throw new BadRequestException("No passkeys are registered for this account yet. Sign in with your password first to register a passkey.");
            }
            builder.username(normalizedEmail);
        }

        AssertionRequest assertionRequest = relyingParty.startAssertion(builder.build());
        String ceremonyId = ceremonyStore.storeAuthenticationCeremony(
                normalizedEmail,
                sessionId,
                assertionRequest,
                null
        );

        try {
            JsonNode credentialsGetNode = objectMapper.readTree(assertionRequest.toCredentialsGetJson());
            JsonNode publicKeyNode = credentialsGetNode.has("publicKey")
                    ? credentialsGetNode.get("publicKey")
                    : credentialsGetNode;

            Map<String, Object> response = new LinkedHashMap<>();
            response.put("ceremonyId", ceremonyId);
            response.put("rpId", webAuthnProperties.getRpId());
            response.put("expiresInSeconds", webAuthnProperties.getChallengeTtlSeconds());
            response.put("publicKey", publicKeyNode);
            log.info("SECURITY_EVENT: Issued WebAuthn assertion challenge [email={}, ceremonyId={}]",
                    normalizedEmail != null ? normalizedEmail : "discoverable", ceremonyId);
            return response;
        } catch (IOException e) {
            throw new BadRequestException("Failed to serialize WebAuthn authentication options");
        }
    }

    /**
     * Verifies the authenticator's cryptographic assertion signature, challenge, origin,
     * RP ID hash, user presence, and signature counter using Yubico java-webauthn-server.
     */
    @Transactional
    public AssertionVerificationOutcome finishAuthentication(
            WebAuthnLoginVerifyRequest request,
            String sessionId) {

        long startNanos = System.nanoTime();
        ChallengeCeremonyStore.AuthenticationCeremony ceremony =
                ceremonyStore.consumeAuthenticationCeremony(request.getCeremonyId(), sessionId);

        String credentialJson = normalizeCredentialJson(request.getCredential());

        PublicKeyCredential<AuthenticatorAssertionResponse, ClientAssertionExtensionOutputs> pkc;
        try {
            pkc = PublicKeyCredential.parseAssertionResponseJson(credentialJson);
        } catch (IOException e) {
            throw new BadRequestException("Invalid WebAuthn assertion response structure: " + e.getMessage());
        }

        FinishAssertionOptions finishOptions = FinishAssertionOptions.builder()
                .request(ceremony.assertionRequest())
                .response(pkc)
                .build();

        AssertionResult result;
        try {
            result = relyingParty.finishAssertion(finishOptions);
        } catch (AssertionFailedException e) {
            if (ceremony.email() != null && securityActivityService != null) {
                userRepository.findByEmailIgnoreCase(ceremony.email()).ifPresent(u ->
                        securityActivityService.recordFailedLoginIndependent(
                                u.getId(),
                                "Failed passkey sign-in verification"
                        )
                );
            }
            log.warn("SECURITY_EVENT: WebAuthn assertion verification failed [ceremonyId={}, reason={}]",
                    ceremony.ceremonyId(), e.getMessage());
            throw new UnauthorizedException("Passkey verification failed: " + e.getMessage());
        }

        if (!result.isSuccess()) {
            throw new UnauthorizedException("Passkey assertion could not be verified");
        }

        String credentialIdBase64Url = result.getCredential().getCredentialId().getBase64Url();
        PasskeyCredential storedCredential = credentialRepository.findByCredentialId(credentialIdBase64Url)
                .orElseThrow(() -> new UnauthorizedException("Registered passkey credential not found"));

        User user = userRepository.findByEmailIgnoreCase(result.getUsername())
                .orElseThrow(() -> new UnauthorizedException("Authenticated user account not found"));

        if (!storedCredential.getUser().getId().equals(user.getId())) {
            throw new UnauthorizedException("Credential ownership mismatch");
        }

        AuthenticatorDataFlags flags = pkc.getResponse().getParsedAuthenticatorData().getFlags();
        storedCredential.setSignatureCounter(result.getSignatureCount());
        storedCredential.setBackupEligible(flags.BE);
        storedCredential.setBackupState(flags.BS);
        storedCredential.setLastUsedAt(Instant.now());
        credentialRepository.save(storedCredential);

        double elapsedMs = Math.round(((System.nanoTime() - startNanos) / 1_000_000.0) * 100.0) / 100.0;
        userService.recordPasskeyTiming(elapsedMs);

        if (securityActivityService != null) {
            securityActivityService.recordEvent(
                    user,
                    "PASSKEY_AUTHENTICATED",
                    "Signed in using passkey \"" + storedCredential.getDisplayName() + "\""
            );
        }

        log.info("SECURITY_EVENT: Successful WebAuthn passkey login [userId={}, credentialId={}, verifyMs={}]",
                user.getId(), storedCredential.getId(), elapsedMs);

        return new AssertionVerificationOutcome(user, toDto(storedCredential), elapsedMs);
    }

    @Transactional(readOnly = true)
    public List<CredentialDto> listUserCredentials(UUID userId) {
        return credentialRepository.findByUserIdOrderByCreatedAtDesc(userId)
                .stream()
                .map(this::toDto)
                .toList();
    }

    /**
     * Deletes a passkey credential after verifying strict ownership by the authenticated user.
     * Ensures the user retains an active password hash so they are not locked out of their account.
     */
    @Transactional
    public void deleteCredential(UUID credentialRecordId, UUID authenticatedUserId) {
        PasskeyCredential credential = credentialRepository.findById(credentialRecordId)
                .orElseThrow(() -> new ResourceNotFoundException("Passkey credential not found"));

        if (!credential.getUser().getId().equals(authenticatedUserId)) {
            log.warn("SECURITY_EVENT: Unauthorized attempt to delete credential [credentialId={}, attackerUserId={}]",
                    credentialRecordId, authenticatedUserId);
            throw new UnauthorizedException("You are not authorized to delete this credential");
        }

        User owner = credential.getUser();
        long remainingPasskeys = credentialRepository.countByUserId(authenticatedUserId);
        if (remainingPasskeys <= 1 && (owner.getPasswordHash() == null || owner.getPasswordHash().isBlank())) {
            throw new BadRequestException("Cannot delete your last passkey without a recovery password configured");
        }

        String credName = credential.getDisplayName();
        credentialRepository.delete(credential);

        if (securityActivityService != null) {
            securityActivityService.recordEvent(
                    owner,
                    "PASSKEY_DELETED",
                    "Removed AegisKey passkey \"" + credName + "\""
            );
        }

        log.info("SECURITY_EVENT: Deleted WebAuthn passkey [userId={}, credentialId={}]",
                authenticatedUserId, credentialRecordId);
    }

    @Transactional
    public CredentialDto updateCredentialName(UUID credentialRecordId, UUID authenticatedUserId, String displayName) {
        if (displayName == null || displayName.isBlank() || displayName.trim().length() > 150) {
            throw new BadRequestException("Passkey name must be between 1 and 150 characters");
        }
        PasskeyCredential credential = credentialRepository.findById(credentialRecordId)
                .orElseThrow(() -> new ResourceNotFoundException("Passkey credential not found"));

        if (!credential.getUser().getId().equals(authenticatedUserId)) {
            throw new UnauthorizedException("You are not authorized to modify this credential");
        }

        credential.setDisplayName(displayName.trim());
        return toDto(credentialRepository.save(credential));
    }

    /**
     * Sanitizes browser credential JSON so unknown browser extension outputs (e.g. PRF, largeBlob)
     * do not fail Yubico's strict Jackson parser.
     */
    private String normalizeCredentialJson(JsonNode credentialNode) {
        try {
            JsonNode tree = credentialNode.isTextual()
                    ? objectMapper.readTree(credentialNode.asText())
                    : credentialNode.deepCopy();
            if (tree instanceof ObjectNode obj) {
                obj.set("clientExtensionResults", objectMapper.createObjectNode());
            }
            return objectMapper.writeValueAsString(tree);
        } catch (IOException e) {
            throw new BadRequestException("Malformed WebAuthn credential JSON");
        }
    }

    public static String sanitizeBase64Url(String value) {
        if (value == null) return "";
        return value.trim()
                .replace('+', '-')
                .replace('/', '_')
                .replaceAll("=+$", "");
    }

    private CredentialDto toDto(PasskeyCredential cred) {
        String rawId = cred.getCredentialId();
        String preview = rawId.length() > 18
                ? rawId.substring(0, 10) + "..." + rawId.substring(rawId.length() - 6)
                : rawId;

        List<String> transports = (cred.getTransports() == null || cred.getTransports().isBlank())
                ? List.of()
                : Arrays.stream(cred.getTransports().split(","))
                        .map(String::trim)
                        .filter(s -> !s.isEmpty())
                        .toList();

        return new CredentialDto(
                cred.getId(),
                preview,
                cred.getDisplayName(),
                cred.getSignatureCounter(),
                transports,
                cred.isBackupEligible(),
                cred.isBackupState(),
                cred.isUvInitialized(),
                cred.getAaguid(),
                cred.getCreatedAt(),
                cred.getLastUsedAt()
        );
    }

    public record RegistrationVerificationOutcome(User user, CredentialDto credential, double verificationTimeMs) {
    }

    public record AssertionVerificationOutcome(User user, CredentialDto credential, double verificationTimeMs) {
    }
}
