package com.example.lab6_jwt;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jws;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.List;

public class JwtAuthFilter extends OncePerRequestFilter {

    private static final Logger log = LoggerFactory.getLogger(JwtAuthFilter.class);
    private static final String BEARER_PREFIX = "Bearer ";
    private static final int TOO_MANY_REQUESTS = 429;

    private final JwtService jwtService;
    private final AuthFailureLimiter limiter;

    public JwtAuthFilter(JwtService jwtService, AuthFailureLimiter limiter) {
        this.jwtService = jwtService;
        this.limiter = limiter;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain chain) throws ServletException, IOException {

        String ip = limiter.clientIp(request);

        if (limiter.isBlocked(ip)) {
            log.warn("Blocked request rejected: ip={}", ip);
            writeError(response, TOO_MANY_REQUESTS, "too_many_requests");
            return;
        }

        String header = request.getHeader(HttpHeaders.AUTHORIZATION);
        if (header == null || header.isBlank()) {
            chain.doFilter(request, response);
            return;
        }

        String authorization = header.trim();
        boolean hasBearer = authorization.length() >= BEARER_PREFIX.length()
                && authorization.regionMatches(true, 0, BEARER_PREFIX, 0, BEARER_PREFIX.length());
        String token = hasBearer
                ? authorization.substring(BEARER_PREFIX.length()).trim()
                : "";

        if (token.isEmpty()) {
            limiter.recordFailure(ip);
            log.debug("Rejected empty bearer token: ip={}", ip);
            writeError(response, HttpServletResponse.SC_UNAUTHORIZED, "invalid_token");
            return;
        }

        try {
            Jws<Claims> jws = jwtService.verify(token);
            Claims claims = jws.getPayload();

            String subject = claims.getSubject();
            String role = claims.get("role", String.class);
            String authority = role == null || role.isBlank()
                    ? "ROLE_USER"
                    : (role.startsWith("ROLE_") ? role : "ROLE_" + role);

            UsernamePasswordAuthenticationToken authentication =
                    new UsernamePasswordAuthenticationToken(
                            subject,
                            null,
                            List.of(new SimpleGrantedAuthority(authority)));

            SecurityContextHolder.getContext().setAuthentication(authentication);
            limiter.clear(ip);
            log.debug("JWT accepted: ip={} subject={} authority={}", ip, subject, authority);

            chain.doFilter(request, response);
        } catch (JwtException | IllegalArgumentException e) {
            limiter.recordFailure(ip);
            log.debug("JWT rejected: ip={} reason={}", ip, e.getClass().getSimpleName());
            writeError(response, HttpServletResponse.SC_UNAUTHORIZED, "invalid_token");
        } finally {
            SecurityContextHolder.clearContext();
        }
    }

    private static void writeError(HttpServletResponse response, int status, String code)
            throws IOException {
        response.setStatus(status);
        response.setContentType("application/json;charset=UTF-8");
        response.getWriter().write("{\"error\":\"" + code + "\"}");
    }
}