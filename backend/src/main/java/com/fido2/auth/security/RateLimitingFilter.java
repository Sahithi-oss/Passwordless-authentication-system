package com.fido2.auth.security;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fido2.auth.dto.ApiErrorResponse;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Per-IP sliding window rate limiter protecting authentication endpoints against
 * brute-force password guessing and WebAuthn challenge exhaustion attacks.
 */
@Component
public class RateLimitingFilter extends OncePerRequestFilter {

    private final int maxRequestsPerMinute;
    private final ObjectMapper objectMapper;
    private final Map<String, WindowBucket> clientBuckets = new ConcurrentHashMap<>();

    public RateLimitingFilter(
            @Value("${app.security.rate-limit.max-requests-per-minute:45}") int maxRequestsPerMinute,
            ObjectMapper objectMapper) {
        this.maxRequestsPerMinute = maxRequestsPerMinute;
        this.objectMapper = objectMapper;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain) throws ServletException, IOException {

        String path = request.getRequestURI();
        if (path != null && path.startsWith("/api/auth/") && "POST".equalsIgnoreCase(request.getMethod())) {
            String clientKey = resolveClientIp(request);
            long nowEpochMinute = Instant.now().getEpochSecond() / 60;

            WindowBucket bucket = clientBuckets.compute(clientKey, (key, existing) -> {
                if (existing == null || existing.epochMinute != nowEpochMinute) {
                    return new WindowBucket(nowEpochMinute, new AtomicInteger(1));
                }
                existing.counter.incrementAndGet();
                return existing;
            });

            if (bucket.counter.get() > maxRequestsPerMinute) {
                response.setStatus(HttpStatus.TOO_MANY_REQUESTS.value());
                response.setContentType(MediaType.APPLICATION_JSON_VALUE);
                ApiErrorResponse errorResponse = new ApiErrorResponse(
                        Instant.now(),
                        HttpStatus.TOO_MANY_REQUESTS.value(),
                        "Too Many Requests",
                        "Rate limit exceeded on authentication endpoint. Please wait before trying again.",
                        null
                );
                response.getWriter().write(objectMapper.writeValueAsString(errorResponse));
                return;
            }
        }

        filterChain.doFilter(request, response);
    }

    private String resolveClientIp(HttpServletRequest request) {
        String forwarded = request.getHeader("X-Forwarded-For");
        if (forwarded != null && !forwarded.isBlank()) {
            return forwarded.split(",")[0].trim();
        }
        return request.getRemoteAddr() != null ? request.getRemoteAddr() : "unknown";
    }

    public void resetBuckets() {
        clientBuckets.clear();
    }

    private record WindowBucket(long epochMinute, AtomicInteger counter) {
    }
}
