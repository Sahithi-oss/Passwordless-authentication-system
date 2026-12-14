package com.fido2.auth.service;

import com.fido2.auth.dto.*;
import com.fido2.auth.entity.User;
import com.fido2.auth.entity.VaultCredential;
import com.fido2.auth.entity.VaultMeta;
import com.fido2.auth.exception.BadRequestException;
import com.fido2.auth.exception.DuplicateResourceException;
import com.fido2.auth.exception.ForbiddenException;
import com.fido2.auth.exception.ResourceNotFoundException;
import com.fido2.auth.repository.VaultCredentialRepository;
import com.fido2.auth.repository.VaultMetaRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.*;

/**
 * Zero-Knowledge Encrypted Vault Service.
 *
 * Security Guarantees:
 * - Stores ciphertext ONLY (AES-256-GCM encrypted_blob + 12-byte iv, PBKDF2 salt + key_check).
 * - Rejects payloads that appear to contain plaintext JSON private keys.
 * - Enforces strict authenticated user ownership on every read, create, update, and delete.
 * - Never logs keys, passwords, ciphertext, or sensitive data.
 */
@Service
public class VaultService {

    private static final int AES_GCM_IV_BYTES = 12;
    private static final int MIN_CIPHERTEXT_BYTES = 16; // AES-GCM tag alone is 16 bytes
    private static final int MAX_CIPHERTEXT_BYTES = 16384;

    private static final Set<String> ALLOWED_EXTENSION_EVENTS = Set.of(
            "VAULT_UNLOCKED",
            "DOMAIN_MISMATCH_BLOCKED"
    );

    private final VaultMetaRepository vaultMetaRepository;
    private final VaultCredentialRepository vaultCredentialRepository;
    private final UserService userService;
    private final SecurityActivityService securityActivityService;

    public VaultService(
            VaultMetaRepository vaultMetaRepository,
            VaultCredentialRepository vaultCredentialRepository,
            UserService userService,
            SecurityActivityService securityActivityService) {
        this.vaultMetaRepository = vaultMetaRepository;
        this.vaultCredentialRepository = vaultCredentialRepository;
        this.userService = userService;
        this.securityActivityService = securityActivityService;
    }

    @Transactional(readOnly = true)
    public VaultMetaResponse getVaultMeta(UUID userId) {
        return vaultMetaRepository.findById(userId)
                .map(m -> new VaultMetaResponse(
                        m.getUserId(),
                        m.getKdfSalt(),
                        m.getKdfIterations(),
                        m.getKeyCheckBlob(),
                        m.getKeyCheckIv(),
                        m.getCreatedAt()
                ))
                .orElseGet(VaultMetaResponse::notInitialized);
    }

    @Transactional
    public VaultMetaResponse upsertVaultMeta(UUID userId, VaultMetaRequest request) {
        User user = userService.findById(userId);
        // Validate Base64URL structure and byte lengths
        byte[] saltBytes = decodeBase64UrlStrict(request.getKdfSalt(), "kdfSalt");
        if (saltBytes.length < 16 || saltBytes.length > 64) {
            throw new BadRequestException("kdfSalt must decode to between 16 and 64 bytes");
        }
        byte[] keyCheckIvBytes = decodeBase64UrlStrict(request.getKeyCheckIv(), "keyCheckIv");
        if (keyCheckIvBytes.length != AES_GCM_IV_BYTES) {
            throw new BadRequestException("keyCheckIv must decode to exactly 12 bytes");
        }
        byte[] keyCheckBlobBytes = decodeBase64UrlStrict(request.getKeyCheckBlob(), "keyCheckBlob");
        if (keyCheckBlobBytes.length < MIN_CIPHERTEXT_BYTES || keyCheckBlobBytes.length > 2048) {
            throw new BadRequestException("keyCheckBlob byte length is invalid");
        }
        rejectIfPlaintextJsonKey(keyCheckBlobBytes);

        VaultMeta meta = vaultMetaRepository.findById(userId).orElseGet(() -> {
            VaultMeta fresh = new VaultMeta();
            fresh.setUser(user);
            fresh.setCreatedAt(Instant.now());
            return fresh;
        });

        meta.setKdfSalt(request.getKdfSalt().trim());
        meta.setKdfIterations(request.getKdfIterations());
        meta.setKeyCheckBlob(request.getKeyCheckBlob().trim());
        meta.setKeyCheckIv(request.getKeyCheckIv().trim());

        VaultMeta saved = vaultMetaRepository.save(meta);
        return new VaultMetaResponse(
                saved.getUserId(),
                saved.getKdfSalt(),
                saved.getKdfIterations(),
                saved.getKeyCheckBlob(),
                saved.getKeyCheckIv(),
                saved.getCreatedAt()
        );
    }

    @Transactional(readOnly = true)
    public List<VaultCredentialResponse> listCredentials(UUID userId) {
        return vaultCredentialRepository.findByUserIdOrderByCreatedAtDesc(userId)
                .stream()
                .map(this::toResponse)
                .toList();
    }

    @Transactional(readOnly = true)
    public VaultCredentialResponse getCredentialById(UUID userId, UUID id) {
        return toResponse(findOwnedCredential(userId, id));
    }

    @Transactional
    public VaultCredentialResponse createCredential(UUID userId, VaultCredentialCreateRequest request) {
        User user = userService.findById(userId);
        String credId = request.getCredentialId().trim();

        if (vaultCredentialRepository.findByUserIdAndCredentialId(userId, credId).isPresent()) {
            throw new DuplicateResourceException("A vault credential with this credentialId already exists");
        }

        byte[] ivBytes = decodeBase64UrlStrict(request.getIv(), "iv");
        if (ivBytes.length != AES_GCM_IV_BYTES) {
            throw new BadRequestException("iv must decode to exactly 12 bytes");
        }
        byte[] blobBytes = decodeBase64UrlStrict(request.getEncryptedBlob(), "encryptedBlob");
        if (blobBytes.length < MIN_CIPHERTEXT_BYTES || blobBytes.length > MAX_CIPHERTEXT_BYTES) {
            throw new BadRequestException("encryptedBlob byte length is out of allowed bounds");
        }
        rejectIfPlaintextJsonKey(blobBytes);

        Instant now = Instant.now();
        VaultCredential entity = new VaultCredential();
        entity.setId(UUID.randomUUID());
        entity.setUser(user);
        entity.setRpId(request.getRpId().trim().toLowerCase(Locale.ROOT));
        entity.setCredentialId(credId);
        entity.setDisplayName(request.getDisplayName().trim());
        entity.setNickname(request.getNickname() != null ? request.getNickname().trim() : null);
        entity.setEncryptedBlob(blobBytes);
        entity.setIv(ivBytes);
        entity.setSignCount(request.getSignCount());
        entity.setDeviceLabel(request.getDeviceLabel() != null ? request.getDeviceLabel().trim() : null);
        entity.setCreatedAt(now);
        entity.setUpdatedAt(now);

        VaultCredential saved = vaultCredentialRepository.save(entity);
        securityActivityService.recordEvent(
                user,
                "VAULT_PASSKEY_CREATED",
                "Created encrypted passkey for " + saved.getRpId() + " (" + saved.getDisplayName() + ")"
        );
        return toResponse(saved);
    }

    @Transactional
    public VaultCredentialResponse updateCredential(
            UUID userId,
            UUID id,
            VaultCredentialUpdateRequest request) {
        VaultCredential entity = findOwnedCredential(userId, id);
        boolean usedEvent = false;

        if (request.getNickname() != null) {
            entity.setNickname(request.getNickname().trim());
        }
        if (request.getDeviceLabel() != null) {
            entity.setDeviceLabel(request.getDeviceLabel().trim());
        }
        if (request.getSignCount() != null && request.getSignCount() >= entity.getSignCount()) {
            if (request.getSignCount() > entity.getSignCount()) {
                usedEvent = true;
            }
            entity.setSignCount(request.getSignCount());
        }
        if (request.getLastUsedAt() != null) {
            if (entity.getLastUsedAt() == null || request.getLastUsedAt().isAfter(entity.getLastUsedAt())) {
                usedEvent = true;
            }
            entity.setLastUsedAt(request.getLastUsedAt());
        }
        if (request.getEncryptedBlob() != null || request.getIv() != null) {
            if (request.getEncryptedBlob() == null || request.getIv() == null) {
                throw new BadRequestException("Both encryptedBlob and iv must be provided together");
            }
            byte[] ivBytes = decodeBase64UrlStrict(request.getIv(), "iv");
            if (ivBytes.length != AES_GCM_IV_BYTES) {
                throw new BadRequestException("iv must decode to exactly 12 bytes");
            }
            byte[] blobBytes = decodeBase64UrlStrict(request.getEncryptedBlob(), "encryptedBlob");
            if (blobBytes.length < MIN_CIPHERTEXT_BYTES || blobBytes.length > MAX_CIPHERTEXT_BYTES) {
                throw new BadRequestException("encryptedBlob byte length is out of allowed bounds");
            }
            rejectIfPlaintextJsonKey(blobBytes);
            entity.setEncryptedBlob(blobBytes);
            entity.setIv(ivBytes);
        }

        entity.setUpdatedAt(Instant.now());
        VaultCredential saved = vaultCredentialRepository.save(entity);

        if (usedEvent) {
            securityActivityService.recordEventByUserId(
                    userId,
                    "VAULT_PASSKEY_USED",
                    "Used encrypted passkey for " + saved.getRpId() + " (" + saved.getDisplayName() + ")"
            );
        }
        return toResponse(saved);
    }

    @Transactional
    public void deleteCredential(UUID userId, UUID id) {
        VaultCredential entity = findOwnedCredential(userId, id);
        String rpId = entity.getRpId();
        String displayName = entity.getDisplayName();
        vaultCredentialRepository.delete(entity);
        securityActivityService.recordEventByUserId(
                userId,
                "VAULT_PASSKEY_DELETED",
                "Deleted encrypted passkey for " + rpId + " (" + displayName + ")"
        );
    }

    @Transactional
    public void recordVaultActivity(UUID userId, VaultActivityEventRequest request) {
        String eventType = request.getEventType().trim().toUpperCase(Locale.ROOT);
        if (!ALLOWED_EXTENSION_EVENTS.contains(eventType)) {
            throw new BadRequestException("Unsupported vault activity event type");
        }
        securityActivityService.recordEventByUserId(userId, eventType, request.getDescription().trim());
    }

    private VaultCredential findOwnedCredential(UUID authenticatedUserId, UUID id) {
        VaultCredential entity = vaultCredentialRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("Vault credential not found"));
        if (!entity.getUser().getId().equals(authenticatedUserId)) {
            throw new ForbiddenException("You are not authorized to access or modify this vault credential");
        }
        return entity;
    }

    private byte[] decodeBase64UrlStrict(String value, String fieldName) {
        if (value == null || value.isBlank()) {
            throw new BadRequestException(fieldName + " is required");
        }
        try {
            String trimmed = value.trim();
            // Accept Base64URL (without padding) or standard Base64
            if (trimmed.contains("-") || trimmed.contains("_") || !trimmed.contains("=")) {
                return Base64.getUrlDecoder().decode(trimmed);
            }
            return Base64.getDecoder().decode(trimmed);
        } catch (IllegalArgumentException e) {
            throw new BadRequestException(fieldName + " must be valid Base64URL ciphertext");
        }
    }

    /**
     * Defense-in-depth check: reject payloads whose decoded bytes look like plaintext JSON JWK private keys.
     */
    private void rejectIfPlaintextJsonKey(byte[] bytes) {
        String prefix = new String(bytes, 0, Math.min(bytes.length, 256), StandardCharsets.UTF_8).trim();
        if (prefix.startsWith("{") && (prefix.contains("\"kty\"") || prefix.contains("\"privateKey") || prefix.contains("\"d\""))) {
            throw new BadRequestException("Plaintext key material is strictly prohibited; send AES-256-GCM ciphertext only");
        }
    }

    private VaultCredentialResponse toResponse(VaultCredential entity) {
        return new VaultCredentialResponse(
                entity.getId(),
                entity.getRpId(),
                entity.getCredentialId(),
                entity.getDisplayName(),
                entity.getNickname(),
                Base64.getUrlEncoder().withoutPadding().encodeToString(entity.getEncryptedBlob()),
                Base64.getUrlEncoder().withoutPadding().encodeToString(entity.getIv()),
                entity.getSignCount(),
                entity.getDeviceLabel(),
                entity.getCreatedAt(),
                entity.getUpdatedAt(),
                entity.getLastUsedAt()
        );
    }
}
