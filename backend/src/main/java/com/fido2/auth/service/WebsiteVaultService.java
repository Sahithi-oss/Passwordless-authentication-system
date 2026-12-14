package com.fido2.auth.service;

import com.fido2.auth.dto.DashboardSummaryResponse;
import com.fido2.auth.dto.WebsiteCredentialEventRequest;
import com.fido2.auth.dto.WebsiteVaultRequest;
import com.fido2.auth.dto.WebsiteVaultResponse;
import com.fido2.auth.entity.User;
import com.fido2.auth.entity.WebsiteCredential;
import com.fido2.auth.entity.WebsiteVaultEntry;
import com.fido2.auth.exception.BadRequestException;
import com.fido2.auth.exception.DuplicateResourceException;
import com.fido2.auth.exception.ResourceNotFoundException;
import com.fido2.auth.exception.UnauthorizedException;
import com.fido2.auth.repository.PasskeyCredentialRepository;
import com.fido2.auth.repository.WebsiteCredentialRepository;
import com.fido2.auth.repository.WebsiteVaultRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.net.URI;
import java.time.Instant;
import java.util.*;
import java.util.stream.Collectors;

/**
 * Service managing the user's Website Vault entries, per-website credential lifecycle records,
 * phishing-resistant domain matching for the Chrome extension, and Dashboard Summary metrics.
 *
 * Security Note:
 * - Enforces strict user ownership on every read, match, update, ceremony event, and delete operation.
 * - Never marks a website credential as "Registered" merely because a local database record was created.
 * - Transitions to "Registered" or "Authentication Available" ONLY after observing a genuine WebAuthn
 *   ceremony on the matching external Relying Party domain via the Chrome Extension.
 * - Never stores third-party private keys or forged credentials.
 */
@Service
public class WebsiteVaultService {

    private static final Set<String> ALLOWED_CATEGORIES = Set.of(
            "Social Media",
            "Education",
            "Work",
            "Finance",
            "Other"
    );

    private static final Set<String> ALLOWED_STATUSES = Set.of(
            "User reported enabled",
            "User reported disabled",
            "Not configured",
            "Verification unavailable",
            "Passkey Enabled",
            "Not Enabled",
            "Not Sure",
            WebsiteCredential.STATUS_NOT_REGISTERED,
            WebsiteCredential.STATUS_REGISTRATION_PENDING,
            WebsiteCredential.STATUS_REGISTERED,
            WebsiteCredential.STATUS_AUTH_AVAILABLE,
            WebsiteCredential.STATUS_INTEGRATION_NOT_SUPPORTED,
            WebsiteCredential.STATUS_REGISTRATION_FAILED
    );

    private final WebsiteVaultRepository websiteVaultRepository;
    private final WebsiteCredentialRepository websiteCredentialRepository;
    private final PasskeyCredentialRepository credentialRepository;
    private final UserService userService;
    private final SecurityActivityService securityActivityService;

    public WebsiteVaultService(
            WebsiteVaultRepository websiteVaultRepository,
            WebsiteCredentialRepository websiteCredentialRepository,
            PasskeyCredentialRepository credentialRepository,
            UserService userService,
            SecurityActivityService securityActivityService) {
        this.websiteVaultRepository = websiteVaultRepository;
        this.websiteCredentialRepository = websiteCredentialRepository;
        this.credentialRepository = credentialRepository;
        this.userService = userService;
        this.securityActivityService = securityActivityService;
    }

    @Transactional
    public WebsiteVaultResponse createWebsite(UUID userId, WebsiteVaultRequest request) {
        User user = userService.findById(userId);
        ValidatedFields validated = validateAndNormalize(request, true);

        // Prevent duplicate/conflicting records for the same user + domain + account email
        // while still allowing multiple different accounts for the same website.
        List<WebsiteVaultEntry> existing = websiteVaultRepository.findByUserIdOrderByCreatedAtDesc(userId);
        boolean duplicateExists = existing.stream().anyMatch(e ->
                normalizeDomain(e.getAllowedDomain()).equalsIgnoreCase(validated.allowedDomain())
                        && e.getEmail().equalsIgnoreCase(validated.email())
        );
        if (duplicateExists) {
            throw new DuplicateResourceException(
                    "An account for " + validated.email() + " on " + validated.allowedDomain()
                            + " already exists in your Website Vault."
            );
        }

        Instant now = Instant.now();
        WebsiteVaultEntry entry = new WebsiteVaultEntry();
        entry.setId(UUID.randomUUID());
        entry.setUser(user);
        entry.setWebsiteName(validated.websiteName());
        entry.setWebsiteUrl(validated.websiteUrl());
        entry.setAllowedDomain(validated.allowedDomain());
        entry.setEmail(validated.email());
        entry.setCategory(validated.category());
        entry.setPasskeyStatus(validated.passkeyStatus());
        entry.setSecuritySettingsUrl(validated.securitySettingsUrl());
        entry.setCreatedAt(now);
        entry.setUpdatedAt(now);

        WebsiteVaultEntry saved = websiteVaultRepository.save(entry);

        // Create dedicated website-specific credential record.
        // Never mark as "Registered" merely because a local DB record was created.
        boolean providerSupported = isProviderPasskeySupported(saved.getWebsiteName(), saved.getWebsiteUrl(), saved.getSecuritySettingsUrl());
        WebsiteCredential credential = new WebsiteCredential();
        credential.setId(UUID.randomUUID());
        credential.setWebsiteVaultEntry(saved);
        credential.setUser(user);
        credential.setCredentialStatus(
                providerSupported
                        ? WebsiteCredential.STATUS_NOT_REGISTERED
                        : WebsiteCredential.STATUS_INTEGRATION_NOT_SUPPORTED
        );
        credential.setIntegrationMode(providerSupported ? "RP_EXTENSION_OBSERVER" : "UNSUPPORTED_RP");
        credential.setCreatedAt(now);
        credential.setUpdatedAt(now);
        WebsiteCredential savedCred = websiteCredentialRepository.save(credential);

        securityActivityService.recordEvent(
                user,
                "VAULT_ENTRY_ADDED",
                "Added " + saved.getWebsiteName() + " (" + saved.getEmail() + ") to Website Vault ["
                        + savedCred.getCredentialStatus() + "]"
        );
        return toResponse(saved, savedCred);
    }

    @Transactional(readOnly = true)
    public List<WebsiteVaultResponse> listUserWebsites(UUID userId) {
        List<WebsiteVaultEntry> entries = websiteVaultRepository.findByUserIdOrderByCreatedAtDesc(userId);
        Map<UUID, WebsiteCredential> credMap = websiteCredentialRepository.findByUserId(userId)
                .stream()
                .collect(Collectors.toMap(
                        c -> c.getWebsiteVaultEntry().getId(),
                        c -> c,
                        (a, b) -> a
                ));

        return entries.stream()
                .map(entry -> toResponse(entry, credMap.get(entry.getId())))
                .toList();
    }

    /**
     * Phishing-resistant hostname matcher used by the AegisKey Chrome Extension.
     * Matches only exact domains or legitimate dot-delimited subdomains.
     */
    @Transactional(readOnly = true)
    public List<WebsiteVaultResponse> matchWebsitesByHostname(UUID userId, String hostname) {
        String normalizedVisited = normalizeDomain(hostname);
        if (normalizedVisited.isEmpty()) {
            return List.of();
        }
        Map<UUID, WebsiteCredential> credMap = websiteCredentialRepository.findByUserId(userId)
                .stream()
                .collect(Collectors.toMap(
                        c -> c.getWebsiteVaultEntry().getId(),
                        c -> c,
                        (a, b) -> a
                ));

        return websiteVaultRepository.findByUserIdOrderByCreatedAtDesc(userId)
                .stream()
                .filter(entry -> isHostnameMatch(
                        normalizedVisited,
                        entry.getAllowedDomain(),
                        entry.getWebsiteUrl()
                ))
                .map(entry -> toResponse(entry, credMap.get(entry.getId())))
                .toList();
    }

    @Transactional(readOnly = true)
    public WebsiteVaultResponse getUserWebsiteById(UUID userId, UUID entryId) {
        WebsiteVaultEntry entry = findOwnedEntry(userId, entryId);
        WebsiteCredential cred = websiteCredentialRepository.findByWebsiteVaultEntryId(entryId).orElse(null);
        return toResponse(entry, cred);
    }

    @Transactional
    public WebsiteVaultResponse updateWebsite(UUID userId, UUID entryId, WebsiteVaultRequest request) {
        WebsiteVaultEntry entry = findOwnedEntry(userId, entryId);
        ValidatedFields validated = validateAndNormalize(request, false);

        entry.setWebsiteName(validated.websiteName());
        entry.setWebsiteUrl(validated.websiteUrl());
        entry.setAllowedDomain(validated.allowedDomain());
        entry.setEmail(validated.email());
        entry.setCategory(validated.category());
        entry.setPasskeyStatus(validated.passkeyStatus());
        entry.setSecuritySettingsUrl(validated.securitySettingsUrl());
        entry.setUpdatedAt(Instant.now());

        WebsiteVaultEntry saved = websiteVaultRepository.save(entry);
        WebsiteCredential cred = getOrCreateCredentialRecord(saved);
        securityActivityService.recordEventByUserId(
                userId,
                "VAULT_ENTRY_UPDATED",
                "Updated " + saved.getWebsiteName() + " details"
        );
        return toResponse(saved, cred);
    }

    @Transactional
    public WebsiteVaultResponse updatePasskeyStatus(UUID userId, UUID entryId, String newStatus) {
        WebsiteVaultEntry entry = findOwnedEntry(userId, entryId);
        String normalizedStatus = normalizeAllowedValue(
                newStatus,
                ALLOWED_STATUSES,
                "Invalid passkey status."
        );

        entry.setPasskeyStatus(normalizedStatus);
        entry.setUpdatedAt(Instant.now());

        WebsiteVaultEntry saved = websiteVaultRepository.save(entry);
        WebsiteCredential cred = getOrCreateCredentialRecord(saved);
        securityActivityService.recordEventByUserId(
                userId,
                "VAULT_ENTRY_UPDATED",
                "Updated " + saved.getWebsiteName() + " status note to " + saved.getPasskeyStatus()
        );
        return toResponse(saved, cred);
    }

    /**
     * Initiates a website-specific passkey registration workflow from the AegisKey dashboard.
     * Sets status to "Registration Pending" (or "Integration Not Supported" if the RP lacks passkey support).
     * Never marks a credential as "Registered" until genuine RP registration is observed.
     */
    @Transactional
    public WebsiteVaultResponse initiateWebsitePasskeyRegistration(UUID userId, UUID entryId) {
        WebsiteVaultEntry entry = findOwnedEntry(userId, entryId);
        WebsiteCredential cred = getOrCreateCredentialRecord(entry);

        String settingsUrl = (entry.getSecuritySettingsUrl() != null && !entry.getSecuritySettingsUrl().isBlank())
                ? entry.getSecuritySettingsUrl()
                : resolveSecuritySettingsUrl(entry.getWebsiteName(), entry.getWebsiteUrl());
        boolean supported = isProviderPasskeySupported(entry.getWebsiteName(), entry.getWebsiteUrl(), settingsUrl);

        if (!supported) {
            cred.setCredentialStatus(WebsiteCredential.STATUS_INTEGRATION_NOT_SUPPORTED);
            cred.setIntegrationMode("UNSUPPORTED_RP");
            cred.setFailureReason(
                    "This website does not expose a known WebAuthn passkey registration endpoint. "
                            + "AegisKey cannot forge or mint a passkey for an unsupported Relying Party."
            );
            cred.setUpdatedAt(Instant.now());
            WebsiteCredential savedCred = websiteCredentialRepository.save(cred);
            securityActivityService.recordEventByUserId(
                    userId,
                    "WEBSITE_PASSKEY_UNSUPPORTED",
                    entry.getWebsiteName() + " does not have a supported WebAuthn passkey registration integration"
            );
            return toResponse(entry, savedCred);
        }

        cred.setCredentialStatus(WebsiteCredential.STATUS_REGISTRATION_PENDING);
        cred.setIntegrationMode("RP_EXTENSION_OBSERVER");
        cred.setFailureReason(null);
        cred.setUpdatedAt(Instant.now());
        WebsiteCredential savedCred = websiteCredentialRepository.save(cred);

        entry.setSecuritySettingsUrl(settingsUrl);
        entry.setUpdatedAt(Instant.now());
        websiteVaultRepository.save(entry);

        securityActivityService.recordEventByUserId(
                userId,
                "WEBSITE_PASSKEY_INITIATED",
                "Initiated passkey registration for " + entry.getWebsiteName() + " (" + entry.getEmail() + ") — awaiting Relying Party verification"
        );
        return toResponse(entry, savedCred);
    }

    /**
     * Processes a genuine WebAuthn ceremony event observed by the AegisKey Chrome Extension
     * on a real external Relying Party (e.g., accounts.google.com, github.com, instagram.com).
     */
    @Transactional
    public List<WebsiteVaultResponse> recordExtensionCredentialEvent(
            UUID userId,
            WebsiteCredentialEventRequest event) {
        if (event == null || event.getEventType() == null || event.getOrigin() == null) {
            throw new BadRequestException("Credential event type and origin are required");
        }

        String originHost = normalizeDomain(extractHostFromUrl(event.getOrigin()));
        String reportedRpId = normalizeDomain(event.getRpId());
        if (originHost.isEmpty()) {
            throw new BadRequestException("Invalid Relying Party origin");
        }
        // Validate that reported rpId (if provided) is a valid suffix of the actual page origin
        if (!reportedRpId.isEmpty() && !matchesDomainOrSubdomain(originHost, reportedRpId)) {
            throw new BadRequestException("Reported RP ID does not match the Relying Party origin");
        }

        List<WebsiteVaultEntry> targetEntries;
        if (event.getWebsiteVaultId() != null) {
            WebsiteVaultEntry owned = findOwnedEntry(userId, event.getWebsiteVaultId());
            if (!isHostnameMatch(originHost, owned.getAllowedDomain(), owned.getWebsiteUrl())) {
                throw new UnauthorizedException("Relying Party origin does not match the target Website Vault domain");
            }
            targetEntries = List.of(owned);
        } else {
            List<WebsiteVaultEntry> matched = websiteVaultRepository.findByUserIdOrderByCreatedAtDesc(userId)
                    .stream()
                    .filter(e -> isHostnameMatch(originHost, e.getAllowedDomain(), e.getWebsiteUrl()))
                    .toList();
            if (matched.isEmpty()) {
                return List.of();
            }
            // Prefer entries currently awaiting registration when a REGISTER event arrives
            if ("REGISTER_SUCCESS".equalsIgnoreCase(event.getEventType())
                    || "REGISTER_FAILED".equalsIgnoreCase(event.getEventType())) {
                List<WebsiteVaultEntry> pending = matched.stream()
                        .filter(e -> {
                            WebsiteCredential c = websiteCredentialRepository.findByWebsiteVaultEntryId(e.getId()).orElse(null);
                            return c != null && WebsiteCredential.STATUS_REGISTRATION_PENDING.equals(c.getCredentialStatus());
                        })
                        .toList();
                targetEntries = pending.isEmpty() ? List.of(matched.get(0)) : pending;
            } else {
                // On AUTH_SUCCESS, prefer entry whose stored credentialIdRef matches, else first matched
                String credId = event.getCredentialId() != null ? event.getCredentialId().trim() : "";
                List<WebsiteVaultEntry> exactCred = matched.stream()
                        .filter(e -> {
                            WebsiteCredential c = websiteCredentialRepository.findByWebsiteVaultEntryId(e.getId()).orElse(null);
                            return c != null && !credId.isEmpty() && credId.equals(c.getCredentialIdRef());
                        })
                        .toList();
                targetEntries = exactCred.isEmpty() ? List.of(matched.get(0)) : exactCred;
            }
        }

        String normalizedEvent = event.getEventType().trim().toUpperCase(Locale.ROOT);
        String transportsCsv = (event.getTransports() != null && !event.getTransports().isEmpty())
                ? String.join(",", event.getTransports())
                : null;
        Instant now = Instant.now();
        List<WebsiteVaultResponse> updatedResponses = new ArrayList<>();

        for (WebsiteVaultEntry entry : targetEntries) {
            WebsiteCredential cred = getOrCreateCredentialRecord(entry);

            if ("REGISTER_SUCCESS".equals(normalizedEvent)) {
                if (event.getCredentialId() == null || event.getCredentialId().isBlank()) {
                    throw new BadRequestException("Public credential ID reference is required for REGISTER_SUCCESS");
                }
                cred.setCredentialStatus(WebsiteCredential.STATUS_REGISTERED);
                cred.setCredentialIdRef(event.getCredentialId().trim());
                cred.setRpId(!reportedRpId.isEmpty() ? reportedRpId : originHost);
                cred.setRelyingPartyOrigin(event.getOrigin().trim());
                if (transportsCsv != null) {
                    cred.setTransports(transportsCsv);
                }
                cred.setFailureReason(null);
                cred.setUpdatedAt(now);
                websiteCredentialRepository.save(cred);

                entry.setPasskeyStatus("User reported enabled");
                entry.setUpdatedAt(now);
                websiteVaultRepository.save(entry);

                securityActivityService.recordEventByUserId(
                        userId,
                        "WEBSITE_PASSKEY_REGISTERED",
                        "Verified passkey registration on " + entry.getWebsiteName()
                                + " (RP: " + cred.getRpId() + ", Account: " + entry.getEmail() + ")"
                );
            } else if ("AUTH_SUCCESS".equals(normalizedEvent)) {
                cred.setCredentialStatus(WebsiteCredential.STATUS_AUTH_AVAILABLE);
                if (event.getCredentialId() != null && !event.getCredentialId().isBlank()) {
                    cred.setCredentialIdRef(event.getCredentialId().trim());
                }
                cred.setRpId(!reportedRpId.isEmpty() ? reportedRpId : originHost);
                cred.setRelyingPartyOrigin(event.getOrigin().trim());
                cred.setLastUsedAt(now);
                cred.setFailureReason(null);
                cred.setUpdatedAt(now);
                websiteCredentialRepository.save(cred);

                entry.setPasskeyStatus("User reported enabled");
                entry.setUpdatedAt(now);
                websiteVaultRepository.save(entry);

                securityActivityService.recordEventByUserId(
                        userId,
                        "WEBSITE_PASSKEY_AUTHENTICATED",
                        "Passkey authentication verified on " + entry.getWebsiteName()
                                + " (RP: " + cred.getRpId() + ", Account: " + entry.getEmail() + ")"
                );
            } else if ("REGISTER_FAILED".equals(normalizedEvent)) {
                if (WebsiteCredential.STATUS_REGISTRATION_PENDING.equals(cred.getCredentialStatus())
                        || WebsiteCredential.STATUS_NOT_REGISTERED.equals(cred.getCredentialStatus())) {
                    cred.setCredentialStatus(WebsiteCredential.STATUS_REGISTRATION_FAILED);
                    cred.setFailureReason(
                            event.getErrorMessage() != null && !event.getErrorMessage().isBlank()
                                    ? event.getErrorMessage().trim()
                                    : "Passkey registration was cancelled or rejected by the authenticator."
                    );
                    cred.setUpdatedAt(now);
                    websiteCredentialRepository.save(cred);

                    securityActivityService.recordEventByUserId(
                            userId,
                            "WEBSITE_PASSKEY_FAILED",
                            "Passkey registration failed on " + entry.getWebsiteName() + ": " + cred.getFailureReason()
                    );
                }
            } else {
                throw new BadRequestException("Unsupported credential event type: " + event.getEventType());
            }

            updatedResponses.add(toResponse(entry, cred));
        }

        return updatedResponses;
    }

    @Transactional
    public void deleteWebsite(UUID userId, UUID entryId) {
        WebsiteVaultEntry entry = findOwnedEntry(userId, entryId);
        String name = entry.getWebsiteName();
        websiteCredentialRepository.deleteByWebsiteVaultEntryId(entryId);
        websiteVaultRepository.delete(entry);
        securityActivityService.recordEventByUserId(
                userId,
                "VAULT_ENTRY_DELETED",
                "Removed " + name + " and its credential record from Website Vault"
        );
    }

    @Transactional(readOnly = true)
    public DashboardSummaryResponse getDashboardSummary(UUID userId) {
        List<WebsiteVaultEntry> allEntries = websiteVaultRepository.findByUserIdOrderByCreatedAtDesc(userId);
        Map<UUID, WebsiteCredential> credMap = websiteCredentialRepository.findByUserId(userId)
                .stream()
                .collect(Collectors.toMap(
                        c -> c.getWebsiteVaultEntry().getId(),
                        c -> c,
                        (a, b) -> a
                ));

        long totalWebsites = allEntries.size();
        long totalPasskeys = credentialRepository.countByUserId(userId);
        long enabledCount = allEntries.stream()
                .filter(e -> {
                    WebsiteCredential c = credMap.get(e.getId());
                    if (c != null) {
                        return isCredentialRegistered(c.getCredentialStatus());
                    }
                    return isEnabledStatus(e.getPasskeyStatus());
                })
                .count();
        long needingSetup = Math.max(0L, totalWebsites - enabledCount);
        long activityCount = securityActivityService.countUserActivity(userId);

        return new DashboardSummaryResponse(
                totalWebsites,
                totalPasskeys,
                enabledCount,
                needingSetup,
                activityCount
        );
    }

    public static boolean isCredentialRegistered(String credentialStatus) {
        if (credentialStatus == null) return false;
        return WebsiteCredential.STATUS_REGISTERED.equalsIgnoreCase(credentialStatus.trim())
                || WebsiteCredential.STATUS_AUTH_AVAILABLE.equalsIgnoreCase(credentialStatus.trim());
    }

    public static boolean isEnabledStatus(String status) {
        if (status == null) return false;
        String s = status.trim();
        return "Passkey Enabled".equalsIgnoreCase(s)
                || "User reported enabled".equalsIgnoreCase(s)
                || WebsiteCredential.STATUS_REGISTERED.equalsIgnoreCase(s)
                || WebsiteCredential.STATUS_AUTH_AVAILABLE.equalsIgnoreCase(s);
    }

    /**
     * Phishing-resistant domain comparison:
     * - Exact match (e.g., github.com == github.com)
     * - Strict dot-boundary subdomain match (e.g., accounts.google.com endsWith ".google.com")
     * - Rejects partial suffix traps such as "evil-google.com" or "google.com.attacker.com"
     */
    public static boolean isHostnameMatch(String visitedHostname, String allowedDomain, String websiteUrl) {
        String visited = normalizeDomain(visitedHostname);
        if (visited.isEmpty()) {
            return false;
        }

        String configuredDomain = normalizeDomain(allowedDomain);
        String urlHost = normalizeDomain(extractHostFromUrl(websiteUrl));

        if (!configuredDomain.isEmpty() && matchesDomainOrSubdomain(visited, configuredDomain)) {
            return true;
        }
        if (!urlHost.isEmpty() && matchesDomainOrSubdomain(visited, urlHost)) {
            return true;
        }

        String targetBasis = configuredDomain.isEmpty() ? urlHost : configuredDomain;
        String registrableConfigured = extractRegistrableHint(targetBasis);
        if (!registrableConfigured.isEmpty() && matchesDomainOrSubdomain(visited, registrableConfigured)) {
            return true;
        }
        // Meta Accounts Center handles passkeys for Instagram and Facebook
        if ((targetBasis.equals("instagram.com") || targetBasis.endsWith(".instagram.com"))
                && matchesDomainOrSubdomain(visited, "instagram.com")) {
            return true;
        }
        if ((targetBasis.equals("facebook.com") || targetBasis.endsWith(".facebook.com"))
                && matchesDomainOrSubdomain(visited, "facebook.com")) {
            return true;
        }
        if ((targetBasis.equals("microsoft.com") || targetBasis.endsWith(".microsoft.com")
                || targetBasis.equals("live.com") || targetBasis.endsWith(".live.com"))
                && (matchesDomainOrSubdomain(visited, "microsoft.com")
                || matchesDomainOrSubdomain(visited, "live.com")
                || matchesDomainOrSubdomain(visited, "microsoftonline.com"))) {
            return true;
        }
        return false;
    }

    private static boolean matchesDomainOrSubdomain(String visitedHost, String targetDomain) {
        if (visitedHost.equals(targetDomain)) {
            return true;
        }
        return visitedHost.endsWith("." + targetDomain);
    }

    private static String extractRegistrableHint(String host) {
        if (host == null || host.isEmpty()) return "";
        if (host.endsWith(".google.com") || host.equals("google.com")) return "google.com";
        if (host.endsWith(".github.com") || host.equals("github.com")) return "github.com";
        if (host.endsWith(".instagram.com") || host.equals("instagram.com")) return "instagram.com";
        if (host.endsWith(".facebook.com") || host.equals("facebook.com")) return "facebook.com";
        return host;
    }

    public static String normalizeDomain(String rawDomain) {
        if (rawDomain == null || rawDomain.isBlank()) {
            return "";
        }
        String cleaned = rawDomain.trim().toLowerCase(Locale.ROOT);
        if (cleaned.startsWith("http://") || cleaned.startsWith("https://")) {
            cleaned = extractHostFromUrl(cleaned);
        }
        int slashIdx = cleaned.indexOf('/');
        if (slashIdx >= 0) {
            cleaned = cleaned.substring(0, slashIdx);
        }
        int colonIdx = cleaned.indexOf(':');
        if (colonIdx >= 0) {
            cleaned = cleaned.substring(0, colonIdx);
        }
        while (cleaned.startsWith(".")) {
            cleaned = cleaned.substring(1);
        }
        while (cleaned.endsWith(".")) {
            cleaned = cleaned.substring(0, cleaned.length() - 1);
        }
        if (cleaned.startsWith("www.") && cleaned.length() > 4) {
            cleaned = cleaned.substring(4);
        }
        return cleaned;
    }

    public static String extractHostFromUrl(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            return "";
        }
        try {
            String candidate = rawUrl.trim();
            if (!candidate.startsWith("http://") && !candidate.startsWith("https://")) {
                candidate = "https://" + candidate;
            }
            URI uri = URI.create(candidate);
            return uri.getHost() != null ? uri.getHost().toLowerCase(Locale.ROOT) : "";
        } catch (IllegalArgumentException e) {
            return "";
        }
    }

    private WebsiteCredential getOrCreateCredentialRecord(WebsiteVaultEntry entry) {
        return websiteCredentialRepository.findByWebsiteVaultEntryId(entry.getId())
                .orElseGet(() -> {
                    boolean supported = isProviderPasskeySupported(
                            entry.getWebsiteName(),
                            entry.getWebsiteUrl(),
                            entry.getSecuritySettingsUrl()
                    );
                    WebsiteCredential cred = new WebsiteCredential();
                    cred.setId(UUID.randomUUID());
                    cred.setWebsiteVaultEntry(entry);
                    cred.setUser(entry.getUser());
                    cred.setCredentialStatus(
                            supported
                                    ? WebsiteCredential.STATUS_NOT_REGISTERED
                                    : WebsiteCredential.STATUS_INTEGRATION_NOT_SUPPORTED
                    );
                    cred.setIntegrationMode(supported ? "RP_EXTENSION_OBSERVER" : "UNSUPPORTED_RP");
                    cred.setCreatedAt(entry.getCreatedAt() != null ? entry.getCreatedAt() : Instant.now());
                    cred.setUpdatedAt(Instant.now());
                    return websiteCredentialRepository.save(cred);
                });
    }

    private WebsiteVaultEntry findOwnedEntry(UUID authenticatedUserId, UUID entryId) {
        WebsiteVaultEntry entry = websiteVaultRepository.findById(entryId)
                .orElseThrow(() -> new ResourceNotFoundException("Website Vault entry not found"));

        if (!entry.getUser().getId().equals(authenticatedUserId)) {
            throw new UnauthorizedException("You are not authorized to access or modify this Website Vault entry");
        }
        return entry;
    }

    private ValidatedFields validateAndNormalize(WebsiteVaultRequest request, boolean defaultStatusWhenBlank) {
        if (request == null) {
            throw new BadRequestException("Website Vault request body is required");
        }
        String name = request.getWebsiteName() != null ? request.getWebsiteName().trim() : "";
        if (name.isEmpty() || name.length() > 150) {
            throw new BadRequestException("Website name must be between 1 and 150 characters");
        }

        String rawUrl = request.getWebsiteUrl() != null ? request.getWebsiteUrl().trim() : "";
        if (rawUrl.isEmpty()) {
            throw new BadRequestException("Website URL is required");
        }
        if (!rawUrl.startsWith("http://") && !rawUrl.startsWith("https://")) {
            rawUrl = "https://" + rawUrl;
        }

        String extractedHost;
        try {
            URI uri = URI.create(rawUrl);
            String scheme = uri.getScheme();
            extractedHost = uri.getHost();
            if (scheme == null || (!"http".equalsIgnoreCase(scheme) && !"https".equalsIgnoreCase(scheme))
                    || extractedHost == null || extractedHost.isBlank()) {
                throw new BadRequestException("Please provide a valid http:// or https:// website URL");
            }
        } catch (IllegalArgumentException e) {
            throw new BadRequestException("Please provide a valid http:// or https:// website URL");
        }

        String allowedDomain = (request.getAllowedDomain() != null && !request.getAllowedDomain().isBlank())
                ? normalizeDomain(request.getAllowedDomain())
                : normalizeDomain(extractedHost);

        if (allowedDomain.isEmpty()) {
            allowedDomain = normalizeDomain(extractedHost);
        }

        String email = request.getEmail() != null ? request.getEmail().trim() : "";
        if (email.length() < 2 || email.length() > 255) {
            throw new BadRequestException("Email or username must be between 2 and 255 characters");
        }

        String category = normalizeAllowedValue(
                request.getCategory(),
                ALLOWED_CATEGORIES,
                "Invalid category. Choose Social Media, Education, Work, Finance, or Other."
        );

        String rawStatus = request.getPasskeyStatus();
        String passkeyStatus;
        if ((rawStatus == null || rawStatus.isBlank()) && defaultStatusWhenBlank) {
            passkeyStatus = "Not configured";
        } else {
            passkeyStatus = normalizeAllowedValue(
                    rawStatus,
                    ALLOWED_STATUSES,
                    "Invalid passkey status."
            );
        }

        String resolvedSettingsUrl = resolveSecuritySettingsUrl(name, rawUrl);
        if (request.getSecuritySettingsUrl() != null && !request.getSecuritySettingsUrl().isBlank()) {
            String customSettings = request.getSecuritySettingsUrl().trim();
            if (customSettings.startsWith("https://") || customSettings.startsWith("http://")) {
                resolvedSettingsUrl = customSettings;
            }
        }

        return new ValidatedFields(name, rawUrl, allowedDomain, email, category, passkeyStatus, resolvedSettingsUrl);
    }

    private String normalizeAllowedValue(String input, Set<String> allowedSet, String errorMessage) {
        if (input == null || input.isBlank()) {
            throw new BadRequestException(errorMessage);
        }
        String trimmed = input.trim();
        for (String allowed : allowedSet) {
            if (allowed.equalsIgnoreCase(trimmed)) {
                return allowed;
            }
        }
        throw new BadRequestException(errorMessage);
    }

    private WebsiteVaultResponse toResponse(WebsiteVaultEntry entry, WebsiteCredential cred) {
        String settingsUrl = (entry.getSecuritySettingsUrl() != null && !entry.getSecuritySettingsUrl().isBlank())
                ? entry.getSecuritySettingsUrl()
                : resolveSecuritySettingsUrl(entry.getWebsiteName(), entry.getWebsiteUrl());
        String domain = (entry.getAllowedDomain() != null && !entry.getAllowedDomain().isBlank())
                ? entry.getAllowedDomain()
                : normalizeDomain(extractHostFromUrl(entry.getWebsiteUrl()));
        List<String> instructions = buildSetupInstructions(entry.getWebsiteName(), settingsUrl);
        boolean providerSupported = isProviderPasskeySupported(entry.getWebsiteName(), entry.getWebsiteUrl(), settingsUrl);

        WebsiteVaultResponse response = new WebsiteVaultResponse(
                entry.getId(),
                entry.getWebsiteName(),
                entry.getWebsiteUrl(),
                domain,
                entry.getEmail(),
                entry.getCategory(),
                entry.getPasskeyStatus(),
                settingsUrl,
                instructions,
                entry.getCreatedAt(),
                entry.getUpdatedAt()
        );
        response.setProviderSupportsPasskeys(providerSupported);

        if (cred != null) {
            response.setCredentialStatus(cred.getCredentialStatus());
            response.setCredentialIdRef(cred.getCredentialIdRef());
            response.setRpId(cred.getRpId());
            response.setRelyingPartyOrigin(cred.getRelyingPartyOrigin());
            response.setTransports(cred.getTransports());
            response.setIntegrationMode(cred.getIntegrationMode());
            response.setFailureReason(cred.getFailureReason());
            response.setLastUsedAt(cred.getLastUsedAt());
        } else {
            response.setCredentialStatus(
                    providerSupported
                            ? WebsiteCredential.STATUS_NOT_REGISTERED
                            : WebsiteCredential.STATUS_INTEGRATION_NOT_SUPPORTED
            );
            response.setIntegrationMode(providerSupported ? "RP_EXTENSION_OBSERVER" : "UNSUPPORTED_RP");
        }

        return response;
    }

    /**
     * Returns true ONLY for Relying Parties that support direct AegisKey passkey registration
     * (currently the local Demo Relying Party at http://localhost:8081, domain "localhost").
     * Real third-party websites such as Gmail and GitHub remain "Integration Not Supported".
     */
    public static boolean isProviderPasskeySupported(String websiteName, String websiteUrl, String securitySettingsUrl) {
        String host = normalizeDomain(extractHostFromUrl(websiteUrl));
        if ("localhost".equals(host) || "127.0.0.1".equals(host)) {
            return true;
        }
        String settingsHost = normalizeDomain(extractHostFromUrl(securitySettingsUrl));
        return "localhost".equals(settingsHost) || "127.0.0.1".equals(settingsHost);
    }

    /**
     * Returns registration/passkey settings URLs.
     * For the Demo Relying Party (localhost:8081), returns http://localhost:8081.
     */
    public static String resolveSecuritySettingsUrl(String websiteName, String websiteUrl) {
        String host = normalizeDomain(extractHostFromUrl(websiteUrl));
        if ("localhost".equals(host) || "127.0.0.1".equals(host)) {
            return (websiteUrl != null && !websiteUrl.isBlank()) ? websiteUrl.trim() : "http://localhost:8081";
        }
        String combined = ((websiteName != null ? websiteName : "") + " " + (websiteUrl != null ? websiteUrl : ""))
                .toLowerCase(Locale.ROOT);
        if (combined.contains("demo rp") || combined.contains("demo relying party")) {
            return "http://localhost:8081";
        }

        if (combined.contains("google") || combined.contains("gmail")) {
            return "https://myaccount.google.com/signinoptions/passkeys";
        }
        if (combined.contains("github")) {
            return "https://github.com/settings/passkeys";
        }
        if (combined.contains("microsoft") || combined.contains("live.com") || combined.contains("outlook") || combined.contains("office")) {
            return "https://account.live.com/proofs/manage";
        }
        if (combined.contains("instagram")) {
            return "https://accountscenter.instagram.com/password_and_security/passkeys";
        }
        if (combined.contains("facebook")) {
            return "https://accountscenter.facebook.com/password_and_security/passkeys";
        }
        if (combined.contains("apple") || combined.contains("icloud")) {
            return "https://appleid.apple.com/account/manage";
        }
        if (combined.contains("linkedin")) {
            return "https://www.linkedin.com/mypreferences/d/sign-in-and-security";
        }
        if (combined.contains("amazon") || combined.contains("aws")) {
            return "https://www.amazon.com/a/settings/approval";
        }
        if (combined.contains("paypal")) {
            return "https://www.paypal.com/myaccount/security";
        }
        if (combined.contains("yahoo")) {
            return "https://login.yahoo.com/myaccount/security";
        }
        if (combined.contains("discord")) {
            return "https://discord.com/channels/@me";
        }
        if (combined.contains("dropbox")) {
            return "https://www.dropbox.com/account/security";
        }
        return null;
    }

    public static List<String> buildSetupInstructions(String websiteName, String securitySettingsUrl) {
        String site = (websiteName != null && !websiteName.isBlank()) ? websiteName : "this website";
        if (securitySettingsUrl != null) {
            return List.of(
                    "Click \"Create Website Passkey\" to start the tracked registration workflow for " + site + " (status becomes Registration Pending).",
                    "Open the official " + site + " passkey settings page and complete your device authenticator prompt (Windows Hello, Touch ID, Face ID, or security key).",
                    "With the AegisKey Chrome Extension signed in, AegisKey automatically observes the real WebAuthn registration on " + site + " and records the public credential reference.",
                    "Status updates to \"Registered\" only after genuine Relying Party completion — and updates Last Used whenever you sign in with that passkey on " + site + "."
            );
        }
        return List.of(
                site + " does not have a known official WebAuthn passkey endpoint configured.",
                "If " + site + " supports WebAuthn passkeys, edit this entry to add its official Passkey Settings URL.",
                "AegisKey will never fabricate or simulate a passkey for an unsupported website."
        );
    }

    private record ValidatedFields(
            String websiteName,
            String websiteUrl,
            String allowedDomain,
            String email,
            String category,
            String passkeyStatus,
            String securitySettingsUrl
    ) {
    }
}
