package com.commerce.auth.integration;

import com.commerce.auth.captcha.CaptchaVerifier;
import com.commerce.auth.captcha.TurnstileCaptchaVerifier;
import com.commerce.auth.exception.BadRequestException;
import com.commerce.auth.exception.ServiceUnavailableException;
import com.commerce.auth.repository.UserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.verify;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** Sign-up must stop before anything is saved when the CAPTCHA check fails. */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Testcontainers
class RegistrationCaptchaIntegrationTest {

    @Container
    @ServiceConnection
    static PostgreSQLContainer postgres = new PostgreSQLContainer("postgres:16-alpine")
            .withDatabaseName("careertrack_test").withUsername("test").withPassword("test");

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private UserRepository userRepository;

    @MockitoBean
    private CaptchaVerifier captchaVerifier;

    private String json(String username, String token) {
        return """
                {"username":"%s","email":"%s@example.com","password":"SecurePassword123!",
                 "termsVersion":"2026-12-05","captchaToken":%s}
                """.formatted(username, username, token == null ? "null" : "\"" + token + "\"");
    }

    private String uniqueUsername() {
        return "cap" + UUID.randomUUID().toString().replace("-", "").substring(0, 12);
    }

    @Test
    void aRejectedTokenSavesNothing() throws Exception {
        String username = uniqueUsername();
        doThrow(new BadRequestException(TurnstileCaptchaVerifier.MISSING_OR_REJECTED))
                .when(captchaVerifier).verify(any());

        mockMvc.perform(post("/api/auth/register").contentType(MediaType.APPLICATION_JSON)
                        .content(json(username, "bad-token")))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value(TurnstileCaptchaVerifier.MISSING_OR_REJECTED));

        assertFalse(userRepository.findByEmail(username + "@example.com").isPresent());
    }

    @Test
    void cloudflareDownSavesNothing() throws Exception {
        String username = uniqueUsername();
        doThrow(new ServiceUnavailableException(TurnstileCaptchaVerifier.UNAVAILABLE))
                .when(captchaVerifier).verify(any());

        mockMvc.perform(post("/api/auth/register").contentType(MediaType.APPLICATION_JSON)
                        .content(json(username, "t")))
                .andExpect(status().isServiceUnavailable());

        assertFalse(userRepository.findByEmail(username + "@example.com").isPresent());
    }

    @Test
    void aGoodTokenSignsUpAndIsPassedToTheCheck() throws Exception {
        String username = uniqueUsername();

        mockMvc.perform(post("/api/auth/register").contentType(MediaType.APPLICATION_JSON)
                        .content(json(username, "good-token")))
                .andExpect(status().isCreated());

        verify(captchaVerifier).verify("good-token");
        assertTrue(userRepository.findByEmail(username + "@example.com").isPresent());
    }
}
