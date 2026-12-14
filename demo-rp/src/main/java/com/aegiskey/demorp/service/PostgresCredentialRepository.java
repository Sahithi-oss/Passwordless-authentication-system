package com.aegiskey.demorp.service;

import com.aegiskey.demorp.entity.DemoRpCredential;
import com.aegiskey.demorp.entity.DemoRpUser;
import com.aegiskey.demorp.repository.DemoRpCredentialRepository;
import com.aegiskey.demorp.repository.DemoRpUserRepository;
import com.yubico.webauthn.CredentialRepository;
import com.yubico.webauthn.RegisteredCredential;
import com.yubico.webauthn.data.ByteArray;
import com.yubico.webauthn.data.PublicKeyCredentialDescriptor;
import org.springframework.context.annotation.Primary;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.*;
import java.util.stream.Collectors;

/**
 * PostgreSQL-backed Yubico CredentialRepository for the Demo Relying Party.
 * Stores users in demo_rp_users and public-key credentials (never private keys)
 * in demo_rp_credentials, completely separate from AegisKey's own tables.
 */
@Component
@Primary
public class PostgresCredentialRepository implements CredentialRepository {

    private final DemoRpUserRepository userRepository;
    private final DemoRpCredentialRepository credentialRepository;
    private final SecureRandom secureRandom = new SecureRandom();

    public PostgresCredentialRepository(
            DemoRpUserRepository userRepository,
            DemoRpCredentialRepository credentialRepository) {
        this.userRepository = userRepository;
        this.credentialRepository = credentialRepository;
    }

    @Transactional
    public DemoRpUser getOrCreateUser(String username, String displayName) {
        String normalized = username.trim().toLowerCase(Locale.ROOT);
        return userRepository.findByUsernameIgnoreCase(normalized).orElseGet(() -> {
            byte[] handleBytes = new byte[32];
            secureRandom.nextBytes(handleBytes);
            String handleB64Url = new ByteArray(handleBytes).getBase64Url();

            DemoRpUser user = new DemoRpUser();
            user.setId(UUID.randomUUID());
            user.setUsername(normalized);
            user.setDisplayName(
                    (displayName != null && !displayName.isBlank()) ? displayName.trim() : normalized
            );
            user.setUserHandle(handleB64Url);
            user.setCreatedAt(Instant.now());
            return userRepository.save(user);
        });
    }

    @Transactional(readOnly = true)
    public Optional<DemoRpUser> findUser(String username) {
        if (username == null || username.isBlank()) {
            return Optional.empty();
        }
        return userRepository.findByUsernameIgnoreCase(username.trim().toLowerCase(Locale.ROOT));
    }

    @Transactional
    public DemoRpCredential saveCredential(
            DemoRpUser user,
            ByteArray credentialId,
            ByteArray publicKeyCose,
            long signatureCount,
            String transports,
            boolean backupEligible,
            boolean backupState) {
        DemoRpCredential entity = new DemoRpCredential();
        entity.setId(UUID.randomUUID());
        entity.setUser(user);
        entity.setCredentialId(credentialId.getBase64Url());
        entity.setPublicKeyCose(publicKeyCose.getBase64Url());
        entity.setSignatureCounter(signatureCount);
        entity.setTransports(transports);
        entity.setBackupEligible(backupEligible);
        entity.setBackupState(backupState);
        entity.setCreatedAt(Instant.now());
        return credentialRepository.save(entity);
    }

    @Transactional
    public void updateSignatureCount(ByteArray credentialId, long newCount) {
        credentialRepository.findByCredentialId(credentialId.getBase64Url()).ifPresent(cred -> {
            cred.setSignatureCounter(newCount);
            cred.setLastUsedAt(Instant.now());
            credentialRepository.save(cred);
        });
    }

    @Transactional(readOnly = true)
    public Optional<DemoRpCredential> findCredentialEntity(String credentialIdB64Url) {
        return credentialRepository.findByCredentialId(credentialIdB64Url);
    }

    @Transactional(readOnly = true)
    public List<DemoRpCredential> findAllCredentials() {
        return credentialRepository.findAllByOrderByCreatedAtDesc();
    }

    @Override
    @Transactional(readOnly = true)
    public Set<PublicKeyCredentialDescriptor> getCredentialIdsForUsername(String username) {
        return findUser(username)
                .map(user -> credentialRepository.findByUserId(user.getId()).stream()
                        .map(c -> {
                            try {
                                return PublicKeyCredentialDescriptor.builder()
                                        .id(ByteArray.fromBase64Url(c.getCredentialId()))
                                        .build();
                            } catch (Exception e) {
                                return null;
                            }
                        })
                        .filter(Objects::nonNull)
                        .collect(Collectors.toSet()))
                .orElseGet(Set::of);
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<ByteArray> getUserHandleForUsername(String username) {
        return findUser(username).map(u -> {
            try {
                return ByteArray.fromBase64Url(u.getUserHandle());
            } catch (Exception e) {
                return null;
            }
        });
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<String> getUsernameForUserHandle(ByteArray userHandle) {
        return userRepository.findByUserHandle(userHandle.getBase64Url())
                .map(DemoRpUser::getUsername);
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<RegisteredCredential> lookup(ByteArray credentialId, ByteArray userHandle) {
        return credentialRepository.findByCredentialId(credentialId.getBase64Url())
                .filter(c -> c.getUser().getUserHandle().equals(userHandle.getBase64Url()))
                .map(this::toRegisteredCredential);
    }

    @Override
    @Transactional(readOnly = true)
    public Set<RegisteredCredential> lookupAll(ByteArray credentialId) {
        return credentialRepository.findByCredentialId(credentialId.getBase64Url())
                .map(c -> Set.of(toRegisteredCredential(c)))
                .orElseGet(Set::of);
    }

    private RegisteredCredential toRegisteredCredential(DemoRpCredential entity) {
        try {
            return RegisteredCredential.builder()
                    .credentialId(ByteArray.fromBase64Url(entity.getCredentialId()))
                    .userHandle(ByteArray.fromBase64Url(entity.getUser().getUserHandle()))
                    .publicKeyCose(ByteArray.fromBase64Url(entity.getPublicKeyCose()))
                    .signatureCount(entity.getSignatureCounter())
                    .build();
        } catch (Exception e) {
            throw new IllegalStateException("Corrupted stored credential bytes", e);
        }
    }
}
