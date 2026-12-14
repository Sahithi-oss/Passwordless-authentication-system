package com.fido2.auth.controller;

import com.fido2.auth.dto.SecurityActivityResponse;
import com.fido2.auth.security.AuthenticatedSessionUser;
import com.fido2.auth.security.SessionAuthHelper;
import com.fido2.auth.service.SecurityActivityService;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/api/security")
public class SecurityActivityController {

    private final SecurityActivityService securityActivityService;
    private final SessionAuthHelper sessionAuthHelper;

    public SecurityActivityController(
            SecurityActivityService securityActivityService,
            SessionAuthHelper sessionAuthHelper) {
        this.securityActivityService = securityActivityService;
        this.sessionAuthHelper = sessionAuthHelper;
    }

    @GetMapping("/activity")
    public ResponseEntity<List<SecurityActivityResponse>> listActivity() {
        AuthenticatedSessionUser principal = sessionAuthHelper.requireAuthenticatedUser();
        return ResponseEntity.ok(securityActivityService.listUserActivity(principal.getUserId()));
    }
}
