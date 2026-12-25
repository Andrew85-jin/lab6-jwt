package com.example.lab6_jwt;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.JwtParser;
import io.jsonwebtoken.JwtParserBuilder;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.MalformedJwtException;
import io.jsonwebtoken.UnsupportedJwtException;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import io.jsonwebtoken.security.SecureDigestAlgorithm;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Component
public class JwtService {

    private static final String ALLOWED_ALG = "HS256";
    private static final Pattern ALG_PATTERN = Pattern.compile("\"alg\"\\s*:\\s*\"([^\"]+)\"");

    private final String issuer;
    private final String audience;
    private final long accessMinutes;
    private final SecretKey key;
    private final JwtParser parser;

    public JwtService(
            @Value("${app.jwt.secret}") String secret,
            @Value("${app.jwt.issuer}") String issuer,
            @Value("${app.jwt.audience}") String audience,
            @Value("${app.jwt.access-minutes}") long accessMinutes) {

        this.issuer = issuer;
        this.audience = audience;
        this.accessMinutes = accessMinutes;

        if (secret == null || secret.isBlank()) {
            throw new IllegalStateException(
                    "JWT_SECRET is not set. Set env variable JWT_SECRET in PowerShell or IntelliJ.");
        }

        final byte[] keyBytes;
        try {
            keyBytes = Decoders.BASE64.decode(secret);
        } catch (RuntimeException e) {
            throw new IllegalStateException("JWT_SECRET is not valid Base64", e);
        }

        if (keyBytes.length < 32) {
            throw new IllegalStateException(
                    "JWT_SECRET must be at least 32 bytes (256 bits) for HS256, got "
                            + keyBytes.length);
        }

        this.key = Keys.hmacShaKeyFor(keyBytes);

        JwtParserBuilder builder = Jwts.parser();

        for (SecureDigestAlgorithm<?, ?> alg : Jwts.SIG.get().values()) {
            if (!ALLOWED_ALG.equals(alg.getId())) {
                builder.sig().remove(alg);
            }
        }

        this.parser = builder
                .verifyWith(key)
                .requireIssuer(issuer)
                .requireAudience(audience)
                .clockSkewSeconds(30)
                .build();
    }

    public String issueAccess(String userId, String role) {
        Instant now = Instant.now();

        return Jwts.builder()
                .subject(userId)
                .claim("role", role)
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plusSeconds(accessMinutes * 60)))
                .issuer(issuer)
                .audience().add(audience).and()
                .signWith(key, Jwts.SIG.HS256)
                .compact();
    }

    private void assertAllowedAlgorithm(String token) {
        String[] parts = token.split("\\.", -1);
        if (parts.length != 3 || parts[2].isEmpty()) {
            throw new MalformedJwtException(
                    "token must be a JWS with a non-empty signature");
        }

        final String headerJson;
        try {
            headerJson = new String(
                    Base64.getUrlDecoder().decode(parts[0]),
                    StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            throw new MalformedJwtException("invalid base64url header", e);
        }

        Matcher m = ALG_PATTERN.matcher(headerJson);
        if (!m.find()) {
            throw new MalformedJwtException("alg header is missing");
        }

        String alg = m.group(1);
        if (!ALLOWED_ALG.equals(alg)) {
            throw new UnsupportedJwtException("alg not allowed: " + alg);
        }
    }

    public Jws<Claims> verify(String token) {
        assertAllowedAlgorithm(token);

        Jws<Claims> jws = parser.parseSignedClaims(token);
        Claims claims = jws.getPayload();

        if (claims.getSubject() == null
                || claims.getExpiration() == null
                || claims.getIssuedAt() == null) {
            throw new MalformedJwtException("missing required claims");
        }
        return jws;
    }
}