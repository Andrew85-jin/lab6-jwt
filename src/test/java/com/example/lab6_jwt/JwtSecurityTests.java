package com.example.lab6_jwt;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
class JwtSecurityTests {

    private static final String IP = "127.0.0.1";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private AuthFailureLimiter limiter;

    @Autowired
    private JwtService jwtService;

    @Autowired
    private ForgedTokenGenerator forgedTokenGenerator;

    @BeforeEach
    void resetLimiter() {
        limiter.clear(IP);
    }

    @Test
    void publicHealthIsOpen() throws Exception {
        mockMvc.perform(get("/api/public/health"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UP"));
    }

    @Test
    void adminWithoutTokenIs401() throws Exception {
        mockMvc.perform(get("/api/admin/data"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("unauthorized"));
    }

    @Test
    void validAdminTokenGives200() throws Exception {
        String token = obtainToken("u1", "ADMIN");

        mockMvc.perform(get("/api/admin/data")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessedBy").value("u1"))
                .andExpect(jsonPath("$.authorities[0]").value("ROLE_ADMIN"));
    }

    @Test
    void userCannotEnterAdminButCanReadMe() throws Exception {
        String token = obtainToken("u2", "USER");

        mockMvc.perform(get("/api/admin/data")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("forbidden"));

        mockMvc.perform(get("/api/user/me")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.subject").value("u2"))
                .andExpect(jsonPath("$.authorities[0]").value("ROLE_USER"));
    }

    @Test
    void algNoneHeaderIs401AndCountsFailure() throws Exception {
        String forged = forgedTokenGenerator.forgeNoneToken("attacker", "ADMIN");

        mockMvc.perform(get("/api/admin/data")
                        .header("Authorization", "Bearer " + forged))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("invalid_token"));

        assertTrue(limiter.isBlocked(IP) == false);
    }

    @Test
    void forgedDemoShowsVulnerableAndSecureParsers() throws Exception {
        mockMvc.perform(get("/api/demo/forged")
                        .param("userId", "attacker")
                        .param("role", "ADMIN"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.header").value("{\"alg\":\"none\"}"))
                .andExpect(jsonPath("$.vulnerableParser").value("ACCEPTED (CWE-347)"))
                .andExpect(jsonPath("$.vulnerableAlg").value("none"))
                .andExpect(jsonPath("$.vulnerableSubject").value("attacker"))
                .andExpect(jsonPath("$.vulnerableRole").value("ADMIN"))
                .andExpect(jsonPath("$.secureParser")
                        .value("REJECTED: MalformedJwtException: token must be a JWS with a non-empty signature"))
                .andExpect(jsonPath("$.secureParserAlgCheck")
                        .value("REJECTED: UnsupportedJwtException: alg not allowed: none"));
    }

    @Test
    void fiveFailuresBlockEvenAValidTokenWith429() throws Exception {
        String forged = forgedTokenGenerator.forgeNoneToken("attacker", "ADMIN");
        String valid = jwtService.issueAccess("u1", "ADMIN");

        for (int i = 0; i < 5; i++) {
            mockMvc.perform(get("/api/admin/data")
                            .header("Authorization", "Bearer " + forged))
                    .andExpect(status().isUnauthorized());
        }

        assertTrue(limiter.isBlocked(IP));

        mockMvc.perform(get("/api/admin/data")
                        .header("Authorization", "Bearer " + valid))
                .andExpect(status().is(429))
                .andExpect(jsonPath("$.error").value("too_many_requests"));
    }

    @Test
    void invalidRoleRequestIs400() throws Exception {
        mockMvc.perform(post("/api/auth/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"userId\":\"u1\",\"role\":\"GOD\"}"))
                .andExpect(status().isBadRequest());
    }

    private String obtainToken(String userId, String role) throws Exception {
        String response = mockMvc.perform(post("/api/auth/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"userId\":\"" + userId + "\",\"role\":\"" + role + "\"}"))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();

        return new ObjectMapper().readTree(response).get("token").asText();
    }
}