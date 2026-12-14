package com.fido2.auth.service;

import com.fido2.auth.entity.PasskeyCredential;
import com.fido2.auth.entity.User;
import com.fido2.auth.repository.PasskeyCredentialRepository;
import com.fido2.auth.repository.UserRepository;
import com.yubico.webauthn.CredentialRepository;
import com.yubico.webauthn.RegisteredCredential;
import com.yubico.webauthn.data.AuthenticatorTransport;
import com.yubico.webauthn.data.ByteArray;
import com.yubico.webauthn.data.PublicKeyCredentialDescriptor;
import com.yubico.webauthn.data.PublicKeyCredentialType;
import com.yubico.webauthn.data.exception.Base64UrlException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.util.*;
import java.util.stream.Collectors;

/**
 * Adapter bridging the Yubico java-webauthn-server CredentialRepository interface
 * with our PostgreSQL JPA repositories (UserRepository and PasskeyCredentialRepository).
 */
@Component
public class YubicoCredentialRepository implements CredentialRepository {

    private static final Logger log = LoggerFactory.getLogger(YubicoCredentialRepository.class);

    private final UserRepository userRepository;
    private final PasskeyCredentialRepository credentialRepository;

    public YubicoCredentialRepository(
            UserRepository userRepository,
            PasskeyCredentialRepository credentialRepository) {
        this.userRepository = userRepository;
        this.credentialRepository = credentialRepository;
    }

    @Override
    public Set<PublicKeyCredentialDescriptor> getCredentialIdsForUsername(String username) {
        List<PasskeyCredential> credentials = credentialRepository.findByUserEmailIgnoreCase(username);
        Set<PublicKeyCredentialDescriptor> descriptors = new LinkedHashSet<>();

        for (PasskeyCredential cred : credentials) {
            try {
                ByteArray idBytes = ByteArray.fromBase64Url(WebAuthnService.sanitizeBase64Url(cred.getCredentialId()));
                Set<AuthenticatorTransport> transports = parseTransports(cred.getTransports());
                PublicKeyCredentialDescriptor.PublicKeyCredentialDescriptorBuilder builder =
                        PublicKeyCredentialDescriptor.builder()
                                .id(idBytes)
                                .type(PublicKeyCredentialType.PUBLIC_KEY);
                if (!transports.isEmpty()) {
                    builder.transports(transports);
                }
                descriptors.add(builder.build());
            } catch (Base64UrlException e) {
                log.warn("Skipping credential with invalid base64url ID: {}", cred.getId());
            }
        }
        return descriptors;
    }

    @Override
    public Optional<ByteArray> getUserHandleForUsername(String username) {
        return userRepository.findByEmailIgnoreCase(username)
                .flatMap(user -> {
                    try {
                        return Optional.of(ByteArray.fromBase64Url(
                                WebAuthnService.sanitizeBase64Url(user.getUserHandle())
                        ));
                    } catch (Base64UrlException e) {
                        log.error("Failed to decode userHandle for user {}", user.getId());
                        return Optional.empty();
                    }
                });
    }

    @Override
    public Optional<String> getUsernameForUserHandle(ByteArray userHandle) {
        String encoded = userHandle.getBase64Url();
        return userRepository.findByUserHandle(encoded)
                .map(User::getEmail);
    }

    @Override
    public Optional<RegisteredCredential> lookup(ByteArray credentialId, ByteArray userHandle) {
        Optional<PasskeyCredential> credOpt = credentialRepository.findByCredentialId(credentialId.getBase64Url());
        if (credOpt.isEmpty()) {
            return Optional.empty();
        }
        PasskeyCredential cred = credOpt.get();
        String storedUserHandle = WebAuthnService.sanitizeBase64Url(cred.getUser().getUserHandle());
        if (!storedUserHandle.equals(userHandle.getBase64Url())) {
            return Optional.empty();
        }
        return toRegisteredCredential(cred);
    }

    @Override
    public Set<RegisteredCredential> lookupAll(ByteArray credentialId) {
        return credentialRepository.findAllByCredentialId(credentialId.getBase64Url())
                .stream()
                .map(this::toRegisteredCredential)
                .flatMap(Optional::stream)
                .collect(Collectors.toSet());
    }

    private Optional<RegisteredCredential> toRegisteredCredential(PasskeyCredential cred) {
        try {
            return Optional.of(
                    RegisteredCredential.builder()
                            .credentialId(ByteArray.fromBase64Url(WebAuthnService.sanitizeBase64Url(cred.getCredentialId())))
                            .userHandle(ByteArray.fromBase64Url(WebAuthnService.sanitizeBase64Url(cred.getUser().getUserHandle())))
                            .publicKeyCose(ByteArray.fromBase64Url(WebAuthnService.sanitizeBase64Url(cred.getPublicKey())))
                            .signatureCount(cred.getSignatureCounter())
                            .build()
            );
        } catch (Base64UrlException e) {
            log.error("Corrupted base64url data on credential {}", cred.getId());
            return Optional.empty();
        }
    }

    private Set<AuthenticatorTransport> parseTransports(String transportsCsv) {
        if (transportsCsv == null || transportsCsv.isBlank()) {
            return Collections.emptySet();
        }
        Set<AuthenticatorTransport> result = new TreeSet<>();
        for (String part : transportsCsv.split(",")) {
            String trimmed = part.trim();
            if (!trimmed.isEmpty()) {
                result.add(AuthenticatorTransport.of(trimmed));
            }
        }
        return result;
    }
}
