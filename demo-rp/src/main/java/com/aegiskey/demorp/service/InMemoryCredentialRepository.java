package com.aegiskey.demorp.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.yubico.webauthn.CredentialRepository;
import com.yubico.webauthn.RegisteredCredential;
import com.yubico.webauthn.data.ByteArray;
import com.yubico.webauthn.data.PublicKeyCredentialDescriptor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;

/**
 * Thread-safe Yubico CredentialRepository for the Demo Relying Party.
 * Persists registered users and credentials to a local JSON file (demo-rp-data.json)
 * so restarting demo-rp does not wipe credentials when testing cross-profile sync.
 */
@Component
public class InMemoryCredentialRepository implements CredentialRepository {

    public record DemoUser(String username, String displayName, ByteArray userHandle) {}

    public static class StoredCredential {
        private final String username;
        private final ByteArray userHandle;
        private final ByteArray credentialId;
        private final ByteArray publicKeyCose;
        private long signatureCount;
        private final Instant createdAt;
        private Instant lastUsedAt;

        public StoredCredential(
                String username,
                ByteArray userHandle,
                ByteArray credentialId,
                ByteArray publicKeyCose,
                long signatureCount,
                Instant createdAt,
                Instant lastUsedAt) {
            this.username = username;
            this.userHandle = userHandle;
            this.credentialId = credentialId;
            this.publicKeyCose = publicKeyCose;
            this.signatureCount = signatureCount;
            this.createdAt = createdAt != null ? createdAt : Instant.now();
            this.lastUsedAt = lastUsedAt;
        }

        public StoredCredential(
                String username,
                ByteArray userHandle,
                ByteArray credentialId,
                ByteArray publicKeyCose,
                long signatureCount) {
            this(username, userHandle, credentialId, publicKeyCose, signatureCount, Instant.now(), null);
        }

        public String getUsername() { return username; }
        public ByteArray getUserHandle() { return userHandle; }
        public ByteArray getCredentialId() { return credentialId; }
        public ByteArray getPublicKeyCose() { return publicKeyCose; }
        public long getSignatureCount() { return signatureCount; }
        public void setSignatureCount(long signatureCount) { this.signatureCount = signatureCount; }
        public Instant getCreatedAt() { return createdAt; }
        public Instant getLastUsedAt() { return lastUsedAt; }
        public void setLastUsedAt(Instant lastUsedAt) { this.lastUsedAt = lastUsedAt; }
    }

    public static class PersistedStore {
        public List<PersistedUser> users = new ArrayList<>();
        public List<PersistedCredential> credentials = new ArrayList<>();
    }

    public static class PersistedUser {
        public String username;
        public String displayName;
        public String userHandleB64Url;
    }

    public static class PersistedCredential {
        public String username;
        public String userHandleB64Url;
        public String credentialIdB64Url;
        public String publicKeyCoseB64Url;
        public long signatureCount;
        public String createdAt;
        public String lastUsedAt;
    }

    private final SecureRandom secureRandom = new SecureRandom();
    private final Map<String, DemoUser> usersByUsername = new ConcurrentHashMap<>();
    private final Map<ByteArray, DemoUser> usersByHandle = new ConcurrentHashMap<>();
    private final Map<ByteArray, StoredCredential> credentialsById = new ConcurrentHashMap<>();
    private final ObjectMapper fileMapper = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);
    private final Path storePath;

    public InMemoryCredentialRepository(
            @Value("${demo-rp.storage-file:demo-rp-data.json}") String storageFile) {
        this.storePath = Path.of(storageFile).toAbsolutePath();
        loadFromDisk();
    }

    public DemoUser getOrCreateUser(String username, String displayName) {
        String normalized = username.trim().toLowerCase(Locale.ROOT);
        DemoUser user = usersByUsername.computeIfAbsent(normalized, key -> {
            byte[] handleBytes = new byte[32];
            secureRandom.nextBytes(handleBytes);
            ByteArray handle = new ByteArray(handleBytes);
            String label = (displayName != null && !displayName.isBlank()) ? displayName.trim() : normalized;
            DemoUser created = new DemoUser(normalized, label, handle);
            usersByHandle.put(handle, created);
            return created;
        });
        saveToDisk();
        return user;
    }

    public Optional<DemoUser> findUser(String username) {
        if (username == null || username.isBlank()) return Optional.empty();
        return Optional.ofNullable(usersByUsername.get(username.trim().toLowerCase(Locale.ROOT)));
    }

    public void saveCredential(StoredCredential credential) {
        credentialsById.put(credential.getCredentialId(), credential);
        saveToDisk();
    }

    public void updateSignatureCount(ByteArray credentialId, long newCount) {
        StoredCredential stored = credentialsById.get(credentialId);
        if (stored != null) {
            stored.setSignatureCount(newCount);
            stored.setLastUsedAt(Instant.now());
            saveToDisk();
        }
    }

    public List<StoredCredential> findAllCredentials() {
        return new ArrayList<>(credentialsById.values());
    }

    private synchronized void loadFromDisk() {
        if (!Files.exists(storePath)) {
            return;
        }
        try {
            PersistedStore data = fileMapper.readValue(storePath.toFile(), PersistedStore.class);
            if (data.users != null) {
                for (PersistedUser u : data.users) {
                    ByteArray handle = ByteArray.fromBase64Url(u.userHandleB64Url);
                    DemoUser user = new DemoUser(u.username, u.displayName, handle);
                    usersByUsername.put(u.username, user);
                    usersByHandle.put(handle, user);
                }
            }
            if (data.credentials != null) {
                for (PersistedCredential c : data.credentials) {
                    ByteArray credId = ByteArray.fromBase64Url(c.credentialIdB64Url);
                    StoredCredential sc = new StoredCredential(
                            c.username,
                            ByteArray.fromBase64Url(c.userHandleB64Url),
                            credId,
                            ByteArray.fromBase64Url(c.publicKeyCoseB64Url),
                            c.signatureCount,
                            c.createdAt != null ? Instant.parse(c.createdAt) : Instant.now(),
                            c.lastUsedAt != null ? Instant.parse(c.lastUsedAt) : null
                    );
                    credentialsById.put(credId, sc);
                }
            }
        } catch (Exception ignored) {
            // Start cleanly if file is empty or unreadable
        }
    }

    private synchronized void saveToDisk() {
        try {
            PersistedStore data = new PersistedStore();
            for (DemoUser u : usersByUsername.values()) {
                PersistedUser pu = new PersistedUser();
                pu.username = u.username();
                pu.displayName = u.displayName();
                pu.userHandleB64Url = u.userHandle().getBase64Url();
                data.users.add(pu);
            }
            for (StoredCredential c : credentialsById.values()) {
                PersistedCredential pc = new PersistedCredential();
                pc.username = c.getUsername();
                pc.userHandleB64Url = c.getUserHandle().getBase64Url();
                pc.credentialIdB64Url = c.getCredentialId().getBase64Url();
                pc.publicKeyCoseB64Url = c.getPublicKeyCose().getBase64Url();
                pc.signatureCount = c.getSignatureCount();
                pc.createdAt = c.getCreatedAt() != null ? c.getCreatedAt().toString() : null;
                pc.lastUsedAt = c.getLastUsedAt() != null ? c.getLastUsedAt().toString() : null;
                data.credentials.add(pc);
            }
            fileMapper.writeValue(storePath.toFile(), data);
        } catch (IOException ignored) {
            // Non-fatal in test environments
        }
    }

    @Override
    public Set<PublicKeyCredentialDescriptor> getCredentialIdsForUsername(String username) {
        String normalized = username.trim().toLowerCase(Locale.ROOT);
        return credentialsById.values().stream()
                .filter(c -> c.getUsername().equals(normalized))
                .map(c -> PublicKeyCredentialDescriptor.builder().id(c.getCredentialId()).build())
                .collect(Collectors.toSet());
    }

    @Override
    public Optional<ByteArray> getUserHandleForUsername(String username) {
        return findUser(username).map(DemoUser::userHandle);
    }

    @Override
    public Optional<String> getUsernameForUserHandle(ByteArray userHandle) {
        return Optional.ofNullable(usersByHandle.get(userHandle)).map(DemoUser::username);
    }

    @Override
    public Optional<RegisteredCredential> lookup(ByteArray credentialId, ByteArray userHandle) {
        StoredCredential stored = credentialsById.get(credentialId);
        if (stored == null || !stored.getUserHandle().equals(userHandle)) {
            return Optional.empty();
        }
        return Optional.of(toRegisteredCredential(stored));
    }

    @Override
    public Set<RegisteredCredential> lookupAll(ByteArray credentialId) {
        StoredCredential stored = credentialsById.get(credentialId);
        if (stored == null) {
            return Set.of();
        }
        return Set.of(toRegisteredCredential(stored));
    }

    private RegisteredCredential toRegisteredCredential(StoredCredential stored) {
        return RegisteredCredential.builder()
                .credentialId(stored.getCredentialId())
                .userHandle(stored.getUserHandle())
                .publicKeyCose(stored.getPublicKeyCose())
                .signatureCount(stored.getSignatureCount())
                .build();
    }
}
