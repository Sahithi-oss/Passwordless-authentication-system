package com.fido2.auth.controller;

import com.fido2.auth.dto.CredentialDto;
import com.fido2.auth.security.AuthenticatedSessionUser;
import com.fido2.auth.security.SessionAuthHelper;
import com.fido2.auth.service.WebAuthnService;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@RestController
@RequestMapping("/api/credentials")
public class CredentialController {

    private final WebAuthnService webAuthnService;
    private final SessionAuthHelper sessionAuthHelper;

    public CredentialController(WebAuthnService webAuthnService, SessionAuthHelper sessionAuthHelper) {
        this.webAuthnService = webAuthnService;
        this.sessionAuthHelper = sessionAuthHelper;
    }

    @GetMapping
    public ResponseEntity<List<CredentialDto>> listCredentials() {
        AuthenticatedSessionUser principal = sessionAuthHelper.requireAuthenticatedUser();
        List<CredentialDto> credentials = webAuthnService.listUserCredentials(principal.getUserId());
        return ResponseEntity.ok(credentials);
    }

    @DeleteMapping("/{id}")
    public ResponseEntity<Map<String, Object>> deleteCredential(@PathVariable("id") UUID id) {
        AuthenticatedSessionUser principal = sessionAuthHelper.requireAuthenticatedUser();
        webAuthnService.deleteCredential(id, principal.getUserId());

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("deleted", true);
        response.put("credentialId", id);
        response.put("message", "Passkey credential permanently revoked and removed");
        return ResponseEntity.ok(response);
    }

    @PatchMapping("/{id}")
    public ResponseEntity<CredentialDto> renameCredential(
            @PathVariable("id") UUID id,
            @RequestBody Map<String, String> body) {
        AuthenticatedSessionUser principal = sessionAuthHelper.requireAuthenticatedUser();
        String displayName = body != null ? body.get("displayName") : null;
        CredentialDto updated = webAuthnService.updateCredentialName(id, principal.getUserId(), displayName);
        return ResponseEntity.ok(updated);
    }
}
