package com.aegiskey.demorp.service;

import com.aegiskey.demorp.entity.DemoRpUser;
import com.aegiskey.demorp.repository.DemoRpUserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Password-based baseline authentication for Demo Relying Party (BCrypt + lockout).
 * Supports adding a password to an existing passkey account (one account may have both).
 */
@Service
public class DemoPasswordAuthService {

    private static final Logger log = LoggerFactory.getLogger(DemoPasswordAuthService.class);

    public static class TooManyAttemptsException extends RuntimeException {
        public TooManyAttemptsException(String message) {
            super(message);
        }
    }

    public static class InvalidCredentialsException extends RuntimeException {
        public InvalidCredentialsException(String message) {
            super(message);
        }
    }

    private final PostgresCredentialRepository credentialRepository;
    private final DemoRpUserRepository userRepository;
    private final BCryptPasswordEncoder passwordEncoder = new BCryptPasswordEncoder(10);
    private final int maxFailedAttempts;
    private final long lockoutSeconds;

    public DemoPasswordAuthService(
            PostgresCredentialRepository credentialRepository,
            DemoRpUserRepository userRepository,
            @Value("${demo-rp.auth.max-failed-attempts:5}") int maxFailedAttempts,
            @Value("${demo-rp.auth.lockout-seconds:60}") long lockoutSeconds) {
        this.credentialRepository = credentialRepository;
        this.userRepository = userRepository;
        this.maxFailedAttempts = maxFailedAttempts;
        this.lockoutSeconds = lockoutSeconds;
    }

    @Transactional
    public Map<String, Object> registerPassword(String username, String displayName, String password) {
        if (username == null || username.isBlank()) {
            throw new IllegalArgumentException("Username is required");
        }
        if (password == null || password.isEmpty()) {
            throw new IllegalArgumentException("Password is required");
        }

        DemoRpUser user = credentialRepository.getOrCreateUser(username, displayName);
        if (user.getPasswordHash() != null && !user.getPasswordHash().isBlank()) {
            throw new IllegalArgumentException("A password is already registered for this account");
        }

        user.setPasswordHash(passwordEncoder.encode(password));
        user.setFailedLoginAttempts(0);
        user.setLockedUntil(null);
        userRepository.save(user);

        log.info("DEMO_RP_PASSWORD_REGISTER: username={}", user.getUsername());

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("registered", true);
        result.put("authenticated", true);
        result.put("username", user.getUsername());
        result.put("displayName", user.getDisplayName());
        result.put("authMethod", "PASSWORD");
        return result;
    }

    @Transactional(noRollbackFor = {
            IllegalArgumentException.class,
            InvalidCredentialsException.class,
            TooManyAttemptsException.class
    })
    public Map<String, Object> loginWithPassword(String username, String password) {
        if (username == null || username.isBlank() || password == null || password.isEmpty()) {
            throw new IllegalArgumentException("Username and password are required");
        }

        String normalized = username.trim().toLowerCase(Locale.ROOT);
        DemoRpUser user = userRepository.findByUsernameIgnoreCase(normalized)
                .orElseThrow(() -> new InvalidCredentialsException("Invalid email or password"));

        if (user.getPasswordHash() == null || user.getPasswordHash().isBlank()) {
            throw new InvalidCredentialsException("Invalid email or password");
        }

        Instant now = Instant.now();
        if (user.getLockedUntil() != null && now.isBefore(user.getLockedUntil())) {
            log.warn("DEMO_RP_PASSWORD_LOCKED: username={} lockedUntil={}", normalized, user.getLockedUntil());
            throw new TooManyAttemptsException(
                    "Too many failed password attempts. Account temporarily locked."
            );
        }

        if (!passwordEncoder.matches(password, user.getPasswordHash())) {
            int nextFailed = user.getFailedLoginAttempts() + 1;
            user.setFailedLoginAttempts(nextFailed);
            if (nextFailed >= maxFailedAttempts) {
                user.setLockedUntil(now.plusSeconds(lockoutSeconds));
                userRepository.save(user);
                log.warn("DEMO_RP_PASSWORD_LOCKOUT_TRIGGERED: username={} attempts={}", normalized, nextFailed);
                throw new TooManyAttemptsException(
                        "Too many failed password attempts. Account temporarily locked."
                );
            }
            userRepository.save(user);
            log.warn("DEMO_RP_PASSWORD_FAILED: username={} attempts={}", normalized, nextFailed);
            throw new InvalidCredentialsException("Invalid email or password");
        }

        user.setFailedLoginAttempts(0);
        user.setLockedUntil(null);
        user.setLastPasswordLoginAt(now);
        userRepository.save(user);

        log.info("DEMO_RP_PASSWORD_LOGIN_SUCCESS: username={}", normalized);

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("authenticated", true);
        result.put("username", user.getUsername());
        result.put("displayName", user.getDisplayName());
        result.put("authMethod", "PASSWORD");
        return result;
    }
}
