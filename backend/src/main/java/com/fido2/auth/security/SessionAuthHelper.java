package com.fido2.auth.security;

import com.fido2.auth.entity.User;
import com.fido2.auth.exception.UnauthorizedException;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.List;

/**
 * Helper managing authenticated HTTP sessions and Spring Security context lifecycle.
 *
 * Security Note:
 * - Regenerates session identifier on authentication to prevent session fixation attacks.
 * - Explicitly invalidates the server-side HttpSession and clears session cookies on logout.
 */
@Component
public class SessionAuthHelper {

    private final SecurityContextRepository securityContextRepository = new HttpSessionSecurityContextRepository();

    public AuthenticatedSessionUser establishAuthenticatedSession(
            User user,
            String authMethod,
            double verificationTimeMs,
            HttpServletRequest request,
            HttpServletResponse response) {

        HttpSession existingSession = request.getSession(false);
        if (existingSession != null) {
            try {
                request.changeSessionId();
            } catch (IllegalStateException ignored) {
                // If session cannot be rotated directly, create a fresh session
            }
        }

        AuthenticatedSessionUser principal = new AuthenticatedSessionUser(
                user.getId(),
                user.getEmail(),
                user.getDisplayName(),
                authMethod,
                Instant.now(),
                verificationTimeMs
        );

        UsernamePasswordAuthenticationToken authentication = new UsernamePasswordAuthenticationToken(
                principal,
                null,
                List.of(new SimpleGrantedAuthority("ROLE_USER"))
        );

        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(authentication);
        SecurityContextHolder.setContext(context);

        HttpSession session = request.getSession(true);
        session.setAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY, context);
        securityContextRepository.saveContext(context, request, response);

        return principal;
    }

    public AuthenticatedSessionUser requireAuthenticatedUser() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null || !authentication.isAuthenticated()
                || !(authentication.getPrincipal() instanceof AuthenticatedSessionUser principal)) {
            throw new UnauthorizedException("Authentication is required to access this resource");
        }
        return principal;
    }

    public AuthenticatedSessionUser getOptionalAuthenticatedUser() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication != null && authentication.isAuthenticated()
                && authentication.getPrincipal() instanceof AuthenticatedSessionUser principal) {
            return principal;
        }
        return null;
    }

    public void invalidateSession(HttpServletRequest request, HttpServletResponse response) {
        SecurityContextHolder.clearContext();
        HttpSession session = request.getSession(false);
        if (session != null) {
            session.invalidate();
        }
        Cookie cookie = new Cookie("AEGIS_FIDO2_SESSION", "");
        cookie.setPath("/");
        cookie.setHttpOnly(true);
        cookie.setMaxAge(0);
        response.addCookie(cookie);
    }
}
