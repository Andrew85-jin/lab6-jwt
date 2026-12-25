package com.example.lab6_jwt;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

@RestController
@RequestMapping("/api")
public class ApiController {

    private static final Set<String> ALLOWED_ROLES = Set.of("USER", "ADMIN");

    private final JwtService jwtService;
    private final ForgedTokenGenerator forgedTokenGenerator;
    private final long accessMinutes;

    public ApiController(
            JwtService jwtService,
            ForgedTokenGenerator forgedTokenGenerator,
            @Value("${app.jwt.access-minutes:15}") long accessMinutes) {
        this.jwtService = jwtService;
        this.forgedTokenGenerator = forgedTokenGenerator;
        this.accessMinutes = accessMinutes;
    }

    @GetMapping("/public/health")
    public Map<String, Object> health() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("status", "UP");
        body.put("time", Instant.now().toString());
        return body;
    }

    @PostMapping("/auth/token")
    public TokenResponse token(@RequestBody TokenRequest request) {
        String userId = request.userId() == null ? "" : request.userId().trim();
        String role = request.role() == null ? "" : request.role().trim().toUpperCase(Locale.ROOT);

        if (userId.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "userId is required");
        }

        if (role.startsWith("ROLE_")) {
            role = role.substring("ROLE_".length());
        }
        if (!ALLOWED_ROLES.contains(role)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "role must be USER or ADMIN");
        }

        String token = jwtService.issueAccess(userId, role);
        return new TokenResponse(token, "Bearer", accessMinutes * 60);
    }

    @GetMapping("/demo/forged")
    public Map<String, Object> forged(
            @RequestParam(defaultValue = "attacker") String userId,
            @RequestParam(defaultValue = "ADMIN") String role) {
        return forgedTokenGenerator.demonstrate(userId, role);
    }

    @GetMapping("/user/me")
    public Map<String, Object> me(Authentication authentication) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("subject", authentication.getName());
        body.put("authorities", authentication.getAuthorities().stream()
                .map(authority -> authority.getAuthority())
                .toList());
        return body;
    }

    @GetMapping("/admin/data")
    public Map<String, Object> adminData(Authentication authentication) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("message", "Sensitive admin data");
        body.put("accessedBy", authentication.getName());
        body.put("authorities", authentication.getAuthorities().stream()
                .map(authority -> authority.getAuthority())
                .toList());
        return body;
    }

    public record TokenRequest(String userId, String role) {
    }

    public record TokenResponse(String token, String tokenType, long expiresInSeconds) {
    }
}