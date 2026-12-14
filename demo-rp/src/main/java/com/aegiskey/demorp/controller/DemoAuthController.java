package com.aegiskey.demorp.controller;

import com.aegiskey.demorp.service.DemoPasswordAuthService;
import com.aegiskey.demorp.service.DemoWebAuthnService;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpSession;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api")
public class DemoAuthController {

    private static final String SESSION_USER = "DEMO_RP_USER";
    private static final String SESSION_CRED_ID = "DEMO_RP_CRED_ID";
    private static final String SESSION_SIGN_COUNT = "DEMO_RP_SIGN_COUNT";
    private static final String SESSION_AUTH_METHOD = "DEMO_RP_AUTH_METHOD";

    private final DemoWebAuthnService webAuthnService;
    private final DemoPasswordAuthService passwordAuthService;
    private final ObjectMapper objectMapper;

    public DemoAuthController(
            DemoWebAuthnService webAuthnService,
            DemoPasswordAuthService passwordAuthService,
            ObjectMapper objectMapper) {
        this.webAuthnService = webAuthnService;
        this.passwordAuthService = passwordAuthService;
        this.objectMapper = objectMapper;
    }

    @PostMapping("/register/options")
    public ResponseEntity<Map<String, Object>> registerOptions(@RequestBody Map<String, String> body) {
        String username = body != null ? body.get("username") : null;
        String displayName = body != null ? body.get("displayName") : null;
        return ResponseEntity.ok(webAuthnService.startRegistration(username, displayName));
    }

    @PostMapping("/register/verify")
    public ResponseEntity<Map<String, Object>> registerVerify(
            @RequestBody Map<String, Object> body,
            HttpSession session) {
        String ceremonyId = body != null && body.get("ceremonyId") != null
                ? String.valueOf(body.get("ceremonyId"))
                : null;
        JsonNode credentialNode = body != null && body.get("credential") != null
                ? objectMapper.valueToTree(body.get("credential"))
                : null;

        Map<String, Object> result = webAuthnService.finishRegistration(ceremonyId, credentialNode);
        session.setAttribute(SESSION_USER, result.get("username"));
        session.setAttribute(SESSION_CRED_ID, result.get("credentialId"));
        session.setAttribute(SESSION_SIGN_COUNT, result.get("signatureCount"));
        session.setAttribute(SESSION_AUTH_METHOD, "PASSKEY");
        return ResponseEntity.status(HttpStatus.CREATED).body(result);
    }

    @PostMapping("/login/options")
    public ResponseEntity<Map<String, Object>> loginOptions(
            @RequestBody(required = false) Map<String, String> body) {
        String username = body != null ? body.get("username") : null;
        return ResponseEntity.ok(webAuthnService.startLogin(username));
    }

    @PostMapping("/login/verify")
    public ResponseEntity<Map<String, Object>> loginVerify(
            @RequestBody Map<String, Object> body,
            HttpSession session) {
        String ceremonyId = body != null && body.get("ceremonyId") != null
                ? String.valueOf(body.get("ceremonyId"))
                : null;
        JsonNode credentialNode = body != null && body.get("credential") != null
                ? objectMapper.valueToTree(body.get("credential"))
                : null;

        Map<String, Object> result = webAuthnService.finishLogin(ceremonyId, credentialNode);
        session.setAttribute(SESSION_USER, result.get("username"));
        session.setAttribute(SESSION_CRED_ID, result.get("credentialId"));
        session.setAttribute(SESSION_SIGN_COUNT, result.get("signatureCount"));
        session.setAttribute(SESSION_AUTH_METHOD, "PASSKEY");
        return ResponseEntity.ok(result);
    }

    @PostMapping("/password/register")
    public ResponseEntity<Map<String, Object>> registerPassword(
            @RequestBody Map<String, String> body,
            HttpSession session) {
        String username = body != null ? body.get("username") : null;
        String displayName = body != null ? body.get("displayName") : null;
        String password = body != null ? body.get("password") : null;

        Map<String, Object> result = passwordAuthService.registerPassword(username, displayName, password);
        session.setAttribute(SESSION_USER, result.get("username"));
        session.setAttribute(SESSION_CRED_ID, "password");
        session.setAttribute(SESSION_SIGN_COUNT, 0);
        session.setAttribute(SESSION_AUTH_METHOD, "PASSWORD");
        return ResponseEntity.status(HttpStatus.CREATED).body(result);
    }

    @PostMapping("/password/login")
    public ResponseEntity<Map<String, Object>> loginPassword(
            @RequestBody Map<String, String> body,
            HttpSession session) {
        String username = body != null ? body.get("username") : null;
        String password = body != null ? body.get("password") : null;

        Map<String, Object> result = passwordAuthService.loginWithPassword(username, password);
        session.setAttribute(SESSION_USER, result.get("username"));
        session.setAttribute(SESSION_CRED_ID, "password");
        session.setAttribute(SESSION_SIGN_COUNT, 0);
        session.setAttribute(SESSION_AUTH_METHOD, "PASSWORD");
        return ResponseEntity.ok(result);
    }

    @GetMapping("/me")
    public ResponseEntity<Map<String, Object>> me(HttpSession session) {
        Object user = session.getAttribute(SESSION_USER);
        Map<String, Object> response = new LinkedHashMap<>();
        if (user == null) {
            response.put("authenticated", false);
            return ResponseEntity.ok(response);
        }
        response.put("authenticated", true);
        response.put("username", user);
        response.put("credentialId", session.getAttribute(SESSION_CRED_ID));
        response.put("signatureCount", session.getAttribute(SESSION_SIGN_COUNT));
        response.put("authMethod", session.getAttribute(SESSION_AUTH_METHOD));
        return ResponseEntity.ok(response);
    }

    @PostMapping("/logout")
    public ResponseEntity<Map<String, Object>> logout(HttpSession session) {
        session.invalidate();
        return ResponseEntity.ok(Map.of("authenticated", false));
    }

    @GetMapping("/credentials")
    public ResponseEntity<List<Map<String, Object>>> listCredentials() {
        return ResponseEntity.ok(webAuthnService.listCredentials());
    }

    @GetMapping("/ceremony-logs")
    public ResponseEntity<List<Map<String, Object>>> getCeremonyLogs() {
        return ResponseEntity.ok(webAuthnService.getRecentCeremonyLogs());
    }

    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<Map<String, Object>> handleBadRequest(IllegalArgumentException ex) {
        return ResponseEntity.badRequest().body(Map.of("error", ex.getMessage()));
    }

    @ExceptionHandler(DemoPasswordAuthService.InvalidCredentialsException.class)
    public ResponseEntity<Map<String, Object>> handleUnauthorized(
            DemoPasswordAuthService.InvalidCredentialsException ex) {
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                .body(Map.of("error", ex.getMessage()));
    }

    @ExceptionHandler(DemoPasswordAuthService.TooManyAttemptsException.class)
    public ResponseEntity<Map<String, Object>> handleTooManyRequests(
            DemoPasswordAuthService.TooManyAttemptsException ex) {
        return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                .body(Map.of("error", ex.getMessage()));
    }
}
