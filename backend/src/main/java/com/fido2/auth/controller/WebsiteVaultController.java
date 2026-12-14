package com.fido2.auth.controller;

import com.fido2.auth.dto.WebsiteCredentialEventRequest;
import com.fido2.auth.dto.WebsiteVaultRequest;
import com.fido2.auth.dto.WebsiteVaultResponse;
import com.fido2.auth.security.AuthenticatedSessionUser;
import com.fido2.auth.security.SessionAuthHelper;
import com.fido2.auth.service.WebsiteVaultService;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@RestController
@RequestMapping("/api/websites")
public class WebsiteVaultController {

    private final WebsiteVaultService websiteVaultService;
    private final SessionAuthHelper sessionAuthHelper;

    public WebsiteVaultController(
            WebsiteVaultService websiteVaultService,
            SessionAuthHelper sessionAuthHelper) {
        this.websiteVaultService = websiteVaultService;
        this.sessionAuthHelper = sessionAuthHelper;
    }

    @PostMapping
    public ResponseEntity<WebsiteVaultResponse> createWebsite(
            @Valid @RequestBody WebsiteVaultRequest request) {
        AuthenticatedSessionUser principal = sessionAuthHelper.requireAuthenticatedUser();
        WebsiteVaultResponse created = websiteVaultService.createWebsite(principal.getUserId(), request);
        return ResponseEntity.status(HttpStatus.CREATED).body(created);
    }

    @GetMapping
    public ResponseEntity<List<WebsiteVaultResponse>> listWebsites() {
        AuthenticatedSessionUser principal = sessionAuthHelper.requireAuthenticatedUser();
        return ResponseEntity.ok(websiteVaultService.listUserWebsites(principal.getUserId()));
    }

    @GetMapping("/match")
    public ResponseEntity<List<WebsiteVaultResponse>> matchWebsitesByHostname(
            @RequestParam("hostname") String hostname) {
        AuthenticatedSessionUser principal = sessionAuthHelper.requireAuthenticatedUser();
        return ResponseEntity.ok(
                websiteVaultService.matchWebsitesByHostname(principal.getUserId(), hostname)
        );
    }

    @GetMapping("/{id}")
    public ResponseEntity<WebsiteVaultResponse> getWebsiteById(@PathVariable("id") UUID id) {
        AuthenticatedSessionUser principal = sessionAuthHelper.requireAuthenticatedUser();
        return ResponseEntity.ok(websiteVaultService.getUserWebsiteById(principal.getUserId(), id));
    }

    @PutMapping("/{id}")
    public ResponseEntity<WebsiteVaultResponse> updateWebsite(
            @PathVariable("id") UUID id,
            @Valid @RequestBody WebsiteVaultRequest request) {
        AuthenticatedSessionUser principal = sessionAuthHelper.requireAuthenticatedUser();
        return ResponseEntity.ok(websiteVaultService.updateWebsite(principal.getUserId(), id, request));
    }

    @PatchMapping("/{id}/status")
    public ResponseEntity<WebsiteVaultResponse> updateWebsitePasskeyStatus(
            @PathVariable("id") UUID id,
            @RequestBody Map<String, String> body) {
        AuthenticatedSessionUser principal = sessionAuthHelper.requireAuthenticatedUser();
        String passkeyStatus = body != null ? body.get("passkeyStatus") : null;
        return ResponseEntity.ok(
                websiteVaultService.updatePasskeyStatus(principal.getUserId(), id, passkeyStatus)
        );
    }

    /**
     * Initiates a website-specific passkey registration workflow from the AegisKey dashboard.
     * Sets status to "Registration Pending" (or "Integration Not Supported") — never "Registered" directly.
     */
    @PostMapping("/{id}/credential/initiate")
    public ResponseEntity<WebsiteVaultResponse> initiateWebsitePasskeyRegistration(
            @PathVariable("id") UUID id) {
        AuthenticatedSessionUser principal = sessionAuthHelper.requireAuthenticatedUser();
        return ResponseEntity.ok(
                websiteVaultService.initiateWebsitePasskeyRegistration(principal.getUserId(), id)
        );
    }

    /**
     * Receives genuine WebAuthn ceremony completion events observed by the AegisKey Chrome Extension
     * on real external Relying Parties (REGISTER_SUCCESS, REGISTER_FAILED, AUTH_SUCCESS).
     */
    @PostMapping("/credential-event")
    public ResponseEntity<List<WebsiteVaultResponse>> recordExtensionCredentialEvent(
            @Valid @RequestBody WebsiteCredentialEventRequest request) {
        AuthenticatedSessionUser principal = sessionAuthHelper.requireAuthenticatedUser();
        return ResponseEntity.ok(
                websiteVaultService.recordExtensionCredentialEvent(principal.getUserId(), request)
        );
    }

    @DeleteMapping("/{id}")
    public ResponseEntity<Map<String, Object>> deleteWebsite(@PathVariable("id") UUID id) {
        AuthenticatedSessionUser principal = sessionAuthHelper.requireAuthenticatedUser();
        websiteVaultService.deleteWebsite(principal.getUserId(), id);

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("deleted", true);
        response.put("id", id);
        response.put("message", "Website Vault entry deleted");
        return ResponseEntity.ok(response);
    }
}
