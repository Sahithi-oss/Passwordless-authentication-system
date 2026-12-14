package com.fido2.auth.service;

import com.fido2.auth.dto.SecurityActivityResponse;
import com.fido2.auth.entity.SecurityActivity;
import com.fido2.auth.entity.User;
import com.fido2.auth.repository.SecurityActivityRepository;
import com.fido2.auth.repository.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * Service recording security and vault events in PostgreSQL without storing
 * passwords, private keys, or raw WebAuthn challenges.
 */
@Service
public class SecurityActivityService {

    private static final Logger log = LoggerFactory.getLogger(SecurityActivityService.class);

    private final SecurityActivityRepository activityRepository;
    private final UserRepository userRepository;

    public SecurityActivityService(
            SecurityActivityRepository activityRepository,
            UserRepository userRepository) {
        this.activityRepository = activityRepository;
        this.userRepository = userRepository;
    }

    @Transactional(propagation = Propagation.REQUIRED)
    public void recordEvent(User user, String eventType, String description) {
        if (user == null) {
            return;
        }
        SecurityActivity activity = new SecurityActivity(
                UUID.randomUUID(),
                user,
                eventType,
                description,
                Instant.now()
        );
        activityRepository.save(activity);
    }

    @Transactional(propagation = Propagation.REQUIRED)
    public void recordEventByUserId(UUID userId, String eventType, String description) {
        if (userId == null) {
            return;
        }
        userRepository.findById(userId).ifPresent(user -> recordEvent(user, eventType, description));
    }

    /**
     * Commits failed login events in an independent transaction so they persist
     * even when the calling authentication method throws UnauthorizedException.
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void recordFailedLoginIndependent(UUID userId, String description) {
        try {
            userRepository.findById(userId).ifPresent(user -> {
                SecurityActivity activity = new SecurityActivity(
                        UUID.randomUUID(),
                        user,
                        "LOGIN_FAILED",
                        description,
                        Instant.now()
                );
                activityRepository.save(activity);
            });
        } catch (Exception e) {
            log.warn("Could not persist failed login activity record: {}", e.getMessage());
        }
    }

    @Transactional(readOnly = true)
    public List<SecurityActivityResponse> listUserActivity(UUID userId) {
        return activityRepository.findTop100ByUserIdOrderByCreatedAtDesc(userId)
                .stream()
                .map(a -> new SecurityActivityResponse(
                        a.getId(),
                        a.getEventType(),
                        a.getDescription(),
                        a.getCreatedAt()
                ))
                .toList();
    }

    @Transactional(readOnly = true)
    public long countUserActivity(UUID userId) {
        return activityRepository.countByUserId(userId);
    }
}
