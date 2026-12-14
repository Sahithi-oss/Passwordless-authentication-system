package com.fido2.auth.controller;

import com.fido2.auth.dto.*;
import com.fido2.auth.security.AuthenticatedSessionUser;
import com.fido2.auth.security.SessionAuthHelper;
import com.fido2.auth.service.VaultService;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@RestController
@RequestMapping("/api/vault")
public class VaultController {

    private final VaultService vaultService;
    private final SessionAuthHelper sessionAuthHelper;

    public VaultController(VaultService vaultService, SessionAuthHelper sessionAuthHelper) {
        this.vaultService = vaultService;
        this.sessionAuthHelper = sessionAuthHelper;
    }

    @GetMapping("/meta")
    public ResponseEntity<VaultMetaResponse> getVaultMeta() {
        AuthenticatedSessionUser principal = sessionAuthHelper.requireAuthenticatedUser();
        return ResponseEntity.ok(vaultService.getVaultMeta(principal.getUserId()));
    }

    @PutMapping("/meta")
    public ResponseEntity<VaultMetaResponse> putVaultMeta(
            @Valid @RequestBody VaultMetaRequest request) {
        AuthenticatedSessionUser principal = sessionAuthHelper.requireAuthenticatedUser();
        return ResponseEntity.ok(vaultService.upsertVaultMeta(principal.getUserId(), request));
    }

    @GetMapping("/credentials")
    public ResponseEntity<List<VaultCredentialResponse>> listVaultCredentials() {
        AuthenticatedSessionUser principal = sessionAuthHelper.requireAuthenticatedUser();
        return ResponseEntity.ok(vaultService.listCredentials(principal.getUserId()));
    }

    @GetMapping("/credentials/{id}")
    public ResponseEntity<VaultCredentialResponse> getVaultCredentialById(@PathVariable("id") UUID id) {
        AuthenticatedSessionUser principal = sessionAuthHelper.requireAuthenticatedUser();
        return ResponseEntity.ok(vaultService.getCredentialById(principal.getUserId(), id));
    }

    @PostMapping("/credentials")
    public ResponseEntity<VaultCredentialResponse> createVaultCredential(
            @Valid @RequestBody VaultCredentialCreateRequest request) {
        AuthenticatedSessionUser principal = sessionAuthHelper.requireAuthenticatedUser();
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(vaultService.createCredential(principal.getUserId(), request));
    }

    @PutMapping("/credentials/{id}")
    public ResponseEntity<VaultCredentialResponse> updateVaultCredential(
            @PathVariable("id") UUID id,
            @Valid @RequestBody VaultCredentialUpdateRequest request) {
        AuthenticatedSessionUser principal = sessionAuthHelper.requireAuthenticatedUser();
        return ResponseEntity.ok(vaultService.updateCredential(principal.getUserId(), id, request));
    }

    @DeleteMapping("/credentials/{id}")
    public ResponseEntity<Map<String, Object>> deleteVaultCredential(@PathVariable("id") UUID id) {
        AuthenticatedSessionUser principal = sessionAuthHelper.requireAuthenticatedUser();
        vaultService.deleteCredential(principal.getUserId(), id);

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("deleted", true);
        response.put("id", id);
        return ResponseEntity.ok(response);
    }

    @PostMapping("/activity")
    public ResponseEntity<Map<String, Object>> recordVaultActivity(
            @Valid @RequestBody VaultActivityEventRequest request) {
        AuthenticatedSessionUser principal = sessionAuthHelper.requireAuthenticatedUser();
        vaultService.recordVaultActivity(principal.getUserId(), request);
        return ResponseEntity.status(HttpStatus.CREATED).body(Map.of("recorded", true));
    }
}
