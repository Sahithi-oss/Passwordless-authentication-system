package com.fido2.auth.controller;

import com.fido2.auth.dto.DashboardSummaryResponse;
import com.fido2.auth.security.AuthenticatedSessionUser;
import com.fido2.auth.security.SessionAuthHelper;
import com.fido2.auth.service.WebsiteVaultService;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/dashboard")
public class DashboardController {

    private final WebsiteVaultService websiteVaultService;
    private final SessionAuthHelper sessionAuthHelper;

    public DashboardController(
            WebsiteVaultService websiteVaultService,
            SessionAuthHelper sessionAuthHelper) {
        this.websiteVaultService = websiteVaultService;
        this.sessionAuthHelper = sessionAuthHelper;
    }

    @GetMapping("/summary")
    public ResponseEntity<DashboardSummaryResponse> getSummary() {
        AuthenticatedSessionUser principal = sessionAuthHelper.requireAuthenticatedUser();
        return ResponseEntity.ok(websiteVaultService.getDashboardSummary(principal.getUserId()));
    }
}
