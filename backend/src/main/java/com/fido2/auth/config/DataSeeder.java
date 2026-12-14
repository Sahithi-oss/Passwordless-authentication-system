package com.fido2.auth.config;

import com.fido2.auth.dto.WebsiteVaultRequest;
import com.fido2.auth.entity.User;
import com.fido2.auth.repository.UserRepository;
import com.fido2.auth.repository.WebsiteVaultRepository;
import com.fido2.auth.service.SecurityActivityService;
import com.fido2.auth.service.WebsiteVaultService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.CommandLineRunner;
import org.springframework.context.annotation.Profile;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.UUID;

/**
 * Ensures initial accounts and starter Website Vault entries exist in PostgreSQL
 * on startup so pgAdmin and the dashboard are populated with real database records.
 */
@Component
@Profile("!test")
public class DataSeeder implements CommandLineRunner {

    private static final Logger log = LoggerFactory.getLogger(DataSeeder.class);

    private final UserRepository userRepository;
    private final WebsiteVaultRepository websiteVaultRepository;
    private final WebsiteVaultService websiteVaultService;
    private final SecurityActivityService securityActivityService;
    private final PasswordEncoder passwordEncoder;

    public DataSeeder(
            UserRepository userRepository,
            WebsiteVaultRepository websiteVaultRepository,
            WebsiteVaultService websiteVaultService,
            SecurityActivityService securityActivityService,
            PasswordEncoder passwordEncoder) {
        this.userRepository = userRepository;
        this.websiteVaultRepository = websiteVaultRepository;
        this.websiteVaultService = websiteVaultService;
        this.securityActivityService = securityActivityService;
        this.passwordEncoder = passwordEncoder;
    }

    @Override
    public void run(String... args) {
        User student = seedAccountIfMissing(
                UUID.fromString("a1b2c3d4-e5f6-4a5b-8c9d-0e1f2a3b4c5d"),
                "student@crypto.edu",
                "Sahithi Gunturu",
                "c2FoaXRoaS1kZW1vLXdlYmF1dGhuLXVzZXItaGFuZGxlLTAx",
                "CryptoPass#2026"
        );

        seedAccountIfMissing(
                UUID.fromString("b2c3d4e5-f6a7-4b6c-9d0e-1f2a3b4c5d6e"),
                "ada@university.edu",
                "Ada Lovelace",
                "YWRhLWxvdmVsYWNlLXdlYmF1dGhuLXVzZXItaGFuZGxlLTAy",
                "StrongSecret#2026"
        );

        if (student != null && websiteVaultRepository.countByUserId(student.getId()) == 0) {
            websiteVaultService.createWebsite(student.getId(), new WebsiteVaultRequest(
                    "Google",
                    "https://accounts.google.com",
                    "sahithi@gmail.com",
                    "Social Media",
                    "Passkey Enabled"
            ));
            websiteVaultService.createWebsite(student.getId(), new WebsiteVaultRequest(
                    "GitHub",
                    "https://github.com",
                    "sahithi@crypto.edu",
                    "Work",
                    "Passkey Enabled"
            ));
            websiteVaultService.createWebsite(student.getId(), new WebsiteVaultRequest(
                    "College Portal",
                    "https://portal.university.edu",
                    "sahithi@crypto.edu",
                    "Education",
                    "Not Enabled"
            ));
            websiteVaultService.createWebsite(student.getId(), new WebsiteVaultRequest(
                    "Microsoft",
                    "https://account.microsoft.com",
                    "sahithi@gmail.com",
                    "Work",
                    "Not Sure"
            ));
            log.info("Seeded starter Website Vault entries for {}", student.getEmail());
        }
    }

    private User seedAccountIfMissing(
            UUID id,
            String email,
            String displayName,
            String userHandle,
            String rawPassword) {
        return userRepository.findByEmailIgnoreCase(email).orElseGet(() -> {
            User user = new User(
                    id,
                    email,
                    displayName,
                    userHandle,
                    passwordEncoder.encode(rawPassword),
                    Instant.now()
            );
            User saved = userRepository.save(user);
            securityActivityService.recordEvent(
                    saved,
                    "USER_REGISTERED",
                    "Initialized AegisKey account for " + saved.getEmail()
            );
            log.info("Seeded initial account in PostgreSQL: {}", email);
            return saved;
        });
    }
}
