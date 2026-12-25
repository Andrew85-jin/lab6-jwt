package com.example.lab6_jwt;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwt;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.JwtParser;
import io.jsonwebtoken.Jwts;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.Map;

@Component
public class ForgedTokenGenerator {

    private static final Logger log = LoggerFactory.getLogger(ForgedTokenGenerator.class);

    private final String issuer;
    private final String audience;
    private final JwtService jwtService;

    /** ⚠️ Навмисно НЕБЕЗПЕЧНИЙ парсер — тільки для навчального демо CWE-347. */
    private final JwtParser vulnerableParser;

    public ForgedTokenGenerator(
            @Value("${app.jwt.issuer}") String issuer,
            @Value("${app.jwt.audience}") String audience,
            JwtService jwtService) {

        this.issuer = issuer;
        this.audience = audience;
        this.jwtService = jwtService;

        this.vulnerableParser = Jwts.parser()
                .unsecured()
                .requireIssuer(issuer)
                .requireAudience(audience)
                .clockSkewSeconds(30)
                .build();
    }

    public String forgeNoneToken(String userId, String role) {
        Instant now = Instant.now();

        return Jwts.builder()
                .subject(userId)
                .claim("role", role)
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plusSeconds(900)))
                .issuer(issuer)
                .audience().add(audience).and()
                .compact();
    }

    public Map<String, Object> demonstrate(String userId, String role) {
        String token = forgeNoneToken(userId, role);

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("forgedToken", token);
        result.put("header", readHeader(token));

        try {
            Jwt<?, Claims> parsed = vulnerableParser.parseUnsecuredClaims(token);
            Claims claims = parsed.getPayload();

            result.put("vulnerableParser", "ACCEPTED (CWE-347)");
            result.put("vulnerableAlg", parsed.getHeader().getAlgorithm());
            result.put("vulnerableSubject", claims.getSubject());
            result.put("vulnerableRole", claims.get("role", String.class));

            log.warn("DEMO insecure parser ACCEPTED alg:none: sub={}", claims.getSubject());
        } catch (JwtException | IllegalArgumentException e) {
            result.put("vulnerableParser", "REJECTED: " + e.getClass().getSimpleName());
        }

        try {
            jwtService.verify(token);
            result.put("secureParser", "ACCEPTED (це було б погано)");
        } catch (JwtException | IllegalArgumentException e) {
            result.put("secureParser", "REJECTED: "
                    + e.getClass().getSimpleName() + ": " + e.getMessage());
        }

        // Фейковий підпис, щоб перевірка дійшла саме до перевірки alg.
        String withFakeSignature = token + "AAAA";
        try {
            jwtService.verify(withFakeSignature);
            result.put("secureParserAlgCheck", "ACCEPTED (це було б погано)");
        } catch (JwtException | IllegalArgumentException e) {
            result.put("secureParserAlgCheck", "REJECTED: "
                    + e.getClass().getSimpleName() + ": " + e.getMessage());
        }

        return result;
    }

    private static String readHeader(String token) {
        String[] parts = token.split("\\.", -1);
        if (parts.length == 0) {
            return "";
        }
        try {
            return new String(
                    Base64.getUrlDecoder().decode(parts[0]),
                    java.nio.charset.StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return "<invalid base64url header>";
        }
    }
}