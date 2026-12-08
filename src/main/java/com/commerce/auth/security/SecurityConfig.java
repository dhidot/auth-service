package com.commerce.auth.security;

/*
@Author Didot
Created on 25/07/2026
@Last Modified on 25/07/2026 22:19
Version 1.0
*/

import com.commerce.auth.security.jwt.JwtAuthenticationFilter;
import com.commerce.auth.service.AdminTwoFactorService;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.authorization.AuthorityAuthorizationManager;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.authorization.AuthorizationManagers;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

import java.util.UUID;

@Configuration
@EnableWebSecurity
@EnableMethodSecurity(prePostEnabled = true)
@RequiredArgsConstructor
public class SecurityConfig {

    private final JwtAuthenticationFilter jwtAuthenticationFilter;
    private final AdminTwoFactorService twoFactorService;

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http)
            throws Exception {

        http
                .csrf(AbstractHttpConfigurer::disable)
                .sessionManagement(session ->
                        session.sessionCreationPolicy(
                                SessionCreationPolicy.STATELESS
                        )
                )
                .authorizeHttpRequests(auth -> auth

                        // Izinkan error dispatch Spring Boot
                        .dispatcherTypeMatchers(DispatcherType.ERROR)
                        .permitAll()

                        // JWKS public key endpoint
                        .requestMatchers(
                                HttpMethod.GET,
                                "/.well-known/jwks.json"
                        ).permitAll()

                        // Internal revocation snapshot for the gateway.
                        // Protected by X-Internal-Api-Key in the controller;
                        // not routed by Caddy or the gateway.
                        .requestMatchers(
                                HttpMethod.GET,
                                "/internal/revocations"
                        ).permitAll()

                        // Public authentication endpoints
                        .requestMatchers(
                                "/api/auth/login",
                                "/api/auth/register",
                                "/api/auth/refresh",
                                "/api/auth/verify-email",
                                "/api/auth/forgot-password",
                                "/api/auth/reset-password",
                                "/v3/api-docs/**",
                                "/swagger-ui/**",
                                "/swagger-ui.html"
                        ).permitAll()

                        // Second login step: before it, an admin reaches only this.
                        .requestMatchers("/api/admin/2fa", "/api/admin/2fa/**")
                        .hasRole("ADMIN")

                        .requestMatchers("/api/admin/**")
                        .access(AuthorizationManagers.allOf(
                                AuthorityAuthorizationManager.hasRole("ADMIN"),
                                secondStepPassed()
                        ))

                        .requestMatchers("/api/career/**")
                        .hasRole("USER")
                        .requestMatchers(
                                HttpMethod.GET,
                                "/actuator/health",
                                "/actuator/health/liveness",
                                "/actuator/health/readiness"
                        ).permitAll()

                        .anyRequest()
                        .authenticated()
                )
                .addFilterBefore(
                        jwtAuthenticationFilter,
                        UsernamePasswordAuthenticationFilter.class
                )
                .exceptionHandling(exceptions -> exceptions
                        .authenticationEntryPoint(
                                (request, response, authException) ->
                                        response.sendError(
                                                HttpServletResponse.SC_UNAUTHORIZED
                                        )
                        )
                        .accessDeniedHandler(
                                (request, response, accessDeniedException) ->
                                        response.sendError(
                                                HttpServletResponse.SC_FORBIDDEN
                                        )
                        )
                );

        return http.build();
    }

    private AuthorizationManager<RequestAuthorizationContext> secondStepPassed() {
        return (authentication, context) -> new AuthorizationDecision(
                authentication.get().getPrincipal() instanceof UserPrincipal admin
                        && twoFactorService.isAllowed(
                        admin.getUser().getId(),
                        (UUID) context.getRequest().getAttribute(JwtAuthenticationFilter.SESSION_ID)
                )
        );
    }

}