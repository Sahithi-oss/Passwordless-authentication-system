package com.fido2.auth.controller;

import com.fido2.auth.dto.*;
import com.fido2.auth.entity.User;
import com.fido2.auth.security.AuthenticatedSessionUser;
import com.fido2.auth.security.SessionAuthHelper;
import com.fido2.auth.service.UserService;
import com.fido2.auth.service.WebAuthnService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.LinkedHashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final UserService userService;
    private final WebAuthnService webAuthnService;
    private final SessionAuthHelper sessionAuthHelper;

    public AuthController(
            UserService userService,
            WebAuthnService webAuthnService,
            SessionAuthHelper sessionAuthHelper) {
        this.userService = userService;
        this.webAuthnService = webAuthnService;
        this.sessionAuthHelper = sessionAuthHelper;
    }

    @PostMapping("/register")
    public ResponseEntity<AuthResponse> registerUser(
            @Valid @RequestBody RegisterUserRequest request,
            HttpServletRequest httpRequest,
            HttpServletResponse httpResponse) {

        User user = userService.registerUser(request);
        AuthenticatedSessionUser principal = sessionAuthHelper.establishAuthenticatedSession(
                user,
                "PASSWORD_REGISTRATION",
                0.0,
                httpRequest,
                httpResponse
        );

        AuthResponse response = new AuthResponse(
                true,
                user.getId(),
                user.getEmail(),
                user.getDisplayName(),
                principal.getAuthMethod(),
                user.getCreatedAt(),
                principal.getAuthenticatedAt(),
                principal.getVerificationTimeMs(),
                0L,
                "Account created successfully. You can now register a FIDO2 passkey."
        );
        return ResponseEntity.status(HttpStatus.CREATED).body(response);
    }

    @PostMapping("/login")
    public ResponseEntity<AuthResponse> loginWithPassword(
            @Valid @RequestBody PasswordLoginRequest request,
            HttpServletRequest httpRequest,
            HttpServletResponse httpResponse) {

        UserService.PasswordVerificationOutcome outcome = userService.authenticatePassword(request);
        User user = outcome.user();
        long passkeyCount = userService.countPasskeys(user.getId());

        AuthenticatedSessionUser principal = sessionAuthHelper.establishAuthenticatedSession(
                user,
                "PASSWORD",
                outcome.verificationTimeMs(),
                httpRequest,
                httpResponse
        );

        AuthResponse response = new AuthResponse(
                true,
                user.getId(),
                user.getEmail(),
                user.getDisplayName(),
                principal.getAuthMethod(),
                user.getCreatedAt(),
                principal.getAuthenticatedAt(),
                outcome.verificationTimeMs(),
                passkeyCount,
                "Signed in with traditional password authentication"
        );
        return ResponseEntity.ok(response);
    }

    @PostMapping("/register/options")
    public ResponseEntity<Map<String, Object>> startPasskeyRegistration(
            @RequestBody(required = false) WebAuthnRegisterOptionsRequest request,
            HttpServletRequest httpRequest) {

        AuthenticatedSessionUser sessionUser = sessionAuthHelper.getOptionalAuthenticatedUser();
        HttpSession session = httpRequest.getSession(true);
        Map<String, Object> options = webAuthnService.startRegistration(request, sessionUser, session.getId());
        return ResponseEntity.ok(options);
    }

    @PostMapping("/register/verify")
    public ResponseEntity<Map<String, Object>> verifyPasskeyRegistration(
            @Valid @RequestBody WebAuthnRegisterVerifyRequest request,
            HttpServletRequest httpRequest,
            HttpServletResponse httpResponse) {

        AuthenticatedSessionUser sessionUser = sessionAuthHelper.getOptionalAuthenticatedUser();
        HttpSession session = httpRequest.getSession(false);
        String sessionId = session != null ? session.getId() : null;

        WebAuthnService.RegistrationVerificationOutcome outcome =
                webAuthnService.finishRegistration(request, sessionUser, sessionId);

        User user = outcome.user();
        long passkeyCount = userService.countPasskeys(user.getId());

        String currentMethod = sessionUser != null ? sessionUser.getAuthMethod() : "FIDO2_PASSKEY";
        AuthenticatedSessionUser principal = sessionAuthHelper.establishAuthenticatedSession(
                user,
                currentMethod,
                outcome.verificationTimeMs(),
                httpRequest,
                httpResponse
        );

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("verified", true);
        response.put("message", "Passkey registered and verified by Yubico WebAuthn server");
        response.put("credential", outcome.credential());
        response.put("verificationTimeMs", outcome.verificationTimeMs());
        response.put("passkeyCount", passkeyCount);
        response.put("user", new AuthResponse(
                true,
                user.getId(),
                user.getEmail(),
                user.getDisplayName(),
                principal.getAuthMethod(),
                user.getCreatedAt(),
                principal.getAuthenticatedAt(),
                outcome.verificationTimeMs(),
                passkeyCount,
                "Passkey registered"
        ));
        return ResponseEntity.status(HttpStatus.CREATED).body(response);
    }

    @PostMapping("/login/options")
    public ResponseEntity<Map<String, Object>> startPasskeyLogin(
            @RequestBody(required = false) WebAuthnLoginOptionsRequest request,
            HttpServletRequest httpRequest) {

        HttpSession session = httpRequest.getSession(true);
        String email = request != null ? request.getEmail() : null;
        Map<String, Object> options = webAuthnService.startAuthentication(email, session.getId());
        return ResponseEntity.ok(options);
    }

    @PostMapping("/login/verify")
    public ResponseEntity<AuthResponse> verifyPasskeyLogin(
            @Valid @RequestBody WebAuthnLoginVerifyRequest request,
            HttpServletRequest httpRequest,
            HttpServletResponse httpResponse) {

        HttpSession session = httpRequest.getSession(false);
        String sessionId = session != null ? session.getId() : null;

        WebAuthnService.AssertionVerificationOutcome outcome =
                webAuthnService.finishAuthentication(request, sessionId);

        User user = outcome.user();
        long passkeyCount = userService.countPasskeys(user.getId());

        AuthenticatedSessionUser principal = sessionAuthHelper.establishAuthenticatedSession(
                user,
                "FIDO2_PASSKEY",
                outcome.verificationTimeMs(),
                httpRequest,
                httpResponse
        );

        AuthResponse response = new AuthResponse(
                true,
                user.getId(),
                user.getEmail(),
                user.getDisplayName(),
                principal.getAuthMethod(),
                user.getCreatedAt(),
                principal.getAuthenticatedAt(),
                outcome.verificationTimeMs(),
                passkeyCount,
                "Authenticated via FIDO2 / WebAuthn passkey signature verification"
        );
        return ResponseEntity.ok(response);
    }

    @GetMapping("/me")
    public ResponseEntity<AuthResponse> getCurrentSession() {
        AuthenticatedSessionUser principal = sessionAuthHelper.requireAuthenticatedUser();
        User user = userService.findById(principal.getUserId());
        long passkeyCount = userService.countPasskeys(user.getId());

        AuthResponse response = new AuthResponse(
                true,
                user.getId(),
                user.getEmail(),
                user.getDisplayName(),
                principal.getAuthMethod(),
                user.getCreatedAt(),
                principal.getAuthenticatedAt(),
                principal.getVerificationTimeMs(),
                passkeyCount,
                "Active authenticated session"
        );
        return ResponseEntity.ok(response);
    }

    @PostMapping("/logout")
    public ResponseEntity<Map<String, Object>> logout(
            HttpServletRequest httpRequest,
            HttpServletResponse httpResponse) {

        sessionAuthHelper.invalidateSession(httpRequest, httpResponse);
        Map<String, Object> response = new LinkedHashMap<>();
        response.put("authenticated", false);
        response.put("message", "Session invalidated and logged out securely");
        return ResponseEntity.ok(response);
    }

    @GetMapping("/comparison")
    public ResponseEntity<Map<String, Object>> getComparisonMetrics() {
        return ResponseEntity.ok(userService.getMeasuredComparisonStats());
    }
}
