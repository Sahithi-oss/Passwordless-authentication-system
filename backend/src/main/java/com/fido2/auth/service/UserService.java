package com.fido2.auth.service;

import com.fido2.auth.dto.PasswordLoginRequest;
import com.fido2.auth.dto.RegisterUserRequest;
import com.fido2.auth.entity.User;
import com.fido2.auth.exception.BadRequestException;
import com.fido2.auth.exception.DuplicateResourceException;
import com.fido2.auth.exception.ResourceNotFoundException;
import com.fido2.auth.exception.UnauthorizedException;
import com.fido2.auth.repository.PasskeyCredentialRepository;
import com.fido2.auth.repository.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentLinkedDeque;

/**
 * Service handling user account registration, BCrypt password authentication,
 * security activity recording, and empirical timing telemetry.
 */
@Service
public class UserService {

    private static final Logger log = LoggerFactory.getLogger(UserService.class);

    private final UserRepository userRepository;
    private final PasskeyCredentialRepository credentialRepository;
    private final PasswordEncoder passwordEncoder;
    private final SecurityActivityService securityActivityService;
    private final SecureRandom secureRandom = new SecureRandom();

    private final Deque<Double> passwordVerifyTimesMs = new ConcurrentLinkedDeque<>();
    private final Deque<Double> passkeyVerifyTimesMs = new ConcurrentLinkedDeque<>();

    public UserService(
            UserRepository userRepository,
            PasskeyCredentialRepository credentialRepository,
            PasswordEncoder passwordEncoder) {
        this(userRepository, credentialRepository, passwordEncoder, null);
    }

    @Autowired
    public UserService(
            UserRepository userRepository,
            PasskeyCredentialRepository credentialRepository,
            PasswordEncoder passwordEncoder,
            SecurityActivityService securityActivityService) {
        this.userRepository = userRepository;
        this.credentialRepository = credentialRepository;
        this.passwordEncoder = passwordEncoder;
        this.securityActivityService = securityActivityService;
    }

    @Transactional
    public User registerUser(RegisterUserRequest request) {
        String normalizedEmail = normalizeEmail(request.getEmail());
        String displayName = request.getDisplayName() != null ? request.getDisplayName().trim() : "";

        if (displayName.length() < 2) {
            throw new BadRequestException("Full name must be at least 2 characters");
        }
        if (request.getPassword() == null || request.getPassword().length() < 8) {
            throw new BadRequestException("Password must be at least 8 characters long");
        }
        if (!request.getPassword().equals(request.getConfirmPassword())) {
            throw new BadRequestException("Password and confirm password do not match");
        }
        if (userRepository.existsByEmailIgnoreCase(normalizedEmail)) {
            throw new DuplicateResourceException("An account with this email address is already registered");
        }

        byte[] userHandleBytes = new byte[32];
        secureRandom.nextBytes(userHandleBytes);
        String userHandleBase64Url = Base64.getUrlEncoder().withoutPadding().encodeToString(userHandleBytes);

        // Hash password using adaptive BCrypt; plaintext is never persisted
        String passwordHash = passwordEncoder.encode(request.getPassword());

        User user = new User(
                UUID.randomUUID(),
                normalizedEmail,
                displayName,
                userHandleBase64Url,
                passwordHash,
                Instant.now()
        );

        User saved = userRepository.save(user);
        if (securityActivityService != null) {
            securityActivityService.recordEvent(
                    saved,
                    "USER_REGISTERED",
                    "Created AegisKey account for " + saved.getEmail()
            );
        }
        log.info("SECURITY_EVENT: Registered new user account [userId={}, email={}]", saved.getId(), saved.getEmail());
        return saved;
    }

    @Transactional
    public PasswordVerificationOutcome authenticatePassword(PasswordLoginRequest request) {
        String normalizedEmail = normalizeEmail(request.getEmail());
        long startNanos = System.nanoTime();

        User user = userRepository.findByEmailIgnoreCase(normalizedEmail)
                .orElseThrow(() -> {
                    log.warn("SECURITY_EVENT: Failed password login for unknown email [email={}]", normalizedEmail);
                    return new UnauthorizedException("Invalid email address or password");
                });

        boolean matches = passwordEncoder.matches(request.getPassword(), user.getPasswordHash());
        double elapsedMs = Math.round(((System.nanoTime() - startNanos) / 1_000_000.0) * 100.0) / 100.0;

        if (!matches) {
            if (securityActivityService != null) {
                securityActivityService.recordFailedLoginIndependent(
                        user.getId(),
                        "Failed password sign-in attempt"
                );
            }
            log.warn("SECURITY_EVENT: Failed password login attempt [userId={}]", user.getId());
            throw new UnauthorizedException("Invalid email address or password");
        }

        recordPasswordTiming(elapsedMs);
        if (securityActivityService != null) {
            securityActivityService.recordEvent(
                    user,
                    "LOGIN_SUCCESS",
                    "Signed in using password verification (" + elapsedMs + " ms)"
            );
        }
        log.info("SECURITY_EVENT: Successful password authentication [userId={}, verifyMs={}]", user.getId(), elapsedMs);
        return new PasswordVerificationOutcome(user, elapsedMs);
    }

    @Transactional(readOnly = true)
    public User findById(UUID userId) {
        return userRepository.findById(userId)
                .orElseThrow(() -> new ResourceNotFoundException("User account not found"));
    }

    @Transactional(readOnly = true)
    public User findByEmail(String email) {
        return userRepository.findByEmailIgnoreCase(normalizeEmail(email))
                .orElseThrow(() -> new ResourceNotFoundException("No account found for email: " + email));
    }

    @Transactional(readOnly = true)
    public long countPasskeys(UUID userId) {
        return credentialRepository.countByUserId(userId);
    }

    public void recordPasswordTiming(double ms) {
        while (passwordVerifyTimesMs.size() >= 100) {
            passwordVerifyTimesMs.pollFirst();
        }
        passwordVerifyTimesMs.addLast(ms);
    }

    public void recordPasskeyTiming(double ms) {
        while (passkeyVerifyTimesMs.size() >= 100) {
            passkeyVerifyTimesMs.pollFirst();
        }
        passkeyVerifyTimesMs.addLast(ms);
    }

    public Map<String, Object> getMeasuredComparisonStats() {
        Map<String, Object> stats = new LinkedHashMap<>();
        stats.put("passwordSampleCount", passwordVerifyTimesMs.size());
        stats.put("passwordAvgVerifyMs", computeAverage(passwordVerifyTimesMs));
        stats.put("passwordSamplesMs", new ArrayList<>(passwordVerifyTimesMs));
        stats.put("passkeySampleCount", passkeyVerifyTimesMs.size());
        stats.put("passkeyAvgVerifyMs", computeAverage(passkeyVerifyTimesMs));
        stats.put("passkeySamplesMs", new ArrayList<>(passkeyVerifyTimesMs));
        return stats;
    }

    private double computeAverage(Collection<Double> values) {
        if (values.isEmpty()) {
            return 0.0;
        }
        double avg = values.stream().mapToDouble(Double::doubleValue).average().orElse(0.0);
        return Math.round(avg * 100.0) / 100.0;
    }

    public static String normalizeEmail(String email) {
        if (email == null || email.isBlank()) {
            throw new BadRequestException("Email address is required");
        }
        return email.trim().toLowerCase(Locale.ROOT);
    }

    public record PasswordVerificationOutcome(User user, double verificationTimeMs) {
    }
}
