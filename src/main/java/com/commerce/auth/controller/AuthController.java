package com.commerce.auth.controller;

/*
@Author Didot
Created on 25/07/2026
@Last Modified on 25/07/2026 22:09
Version 1.0
*/

import com.commerce.auth.common.ApiResponse;
import com.commerce.auth.dto.request.*;
import com.commerce.auth.dto.response.LoginResponse;
import com.commerce.auth.dto.response.MeResponse;
import com.commerce.auth.dto.response.RefreshTokenResponse;
import com.commerce.auth.dto.response.RegisterResponse;
import com.commerce.auth.entity.User;
import com.commerce.auth.security.UserPrincipal;
import com.commerce.auth.service.AuthService;
import com.commerce.auth.service.EmailVerificationService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/auth")
@RequiredArgsConstructor
public class AuthController {


    private final AuthService authService;
    private final EmailVerificationService emailVerificationService;
    private final com.commerce.auth.service.LoginAttemptService loginAttemptService;
    private final com.commerce.auth.service.PasswordResetService passwordResetService;
    private final com.commerce.auth.service.AccountService accountService;
    private final com.commerce.auth.captcha.CaptchaVerifier captchaVerifier;


    @PostMapping("/register")
    public ResponseEntity<ApiResponse<RegisterResponse>> register(
            @Valid @RequestBody RegisterRequest request
    ) {

        // Before anything is saved or emailed, so bots cannot make accounts.
        captchaVerifier.verify(request.captchaToken());

        RegisterResponse response = authService.register(request);

        return ResponseEntity
                .status(HttpStatus.CREATED)
                .body(
                        ApiResponse.<RegisterResponse>builder()
                                .code("201")
                                .message("Registration successful")
                                .data(response)
                                .build()
                );
    }

    @PostMapping("/verify-email")
    public ResponseEntity<ApiResponse<Void>> verifyEmail(
            @Valid @RequestBody VerifyEmailRequest request
    ) {

        emailVerificationService.verifyEmail(request.token());

        return ResponseEntity.ok(
                ApiResponse.<Void>builder()
                        .code("200")
                        .message("Email verified successfully")
                        .build()
        );
    }

    /** Same answer whether or not the email has an account. */
    @PostMapping("/forgot-password")
    public ResponseEntity<ApiResponse<Void>> forgotPassword(
            @Valid @RequestBody ForgotPasswordRequest request
    ) {

        passwordResetService.requestReset(request.email());

        return ResponseEntity.ok(
                ApiResponse.<Void>builder()
                        .code("200")
                        .message("If an account exists for this email, we sent a link to reset the password.")
                        .build()
        );
    }

    @PostMapping("/reset-password")
    public ResponseEntity<ApiResponse<Void>> resetPassword(
            @Valid @RequestBody ResetPasswordRequest request
    ) {

        passwordResetService.resetPassword(request.token(), request.newPassword());

        return ResponseEntity.ok(
                ApiResponse.<Void>builder()
                        .code("200")
                        .message("Password reset successfully")
                        .build()
        );
    }

    @PostMapping("/login")
    public ResponseEntity<ApiResponse<LoginResponse>> login(
            @Valid @RequestBody LoginRequest request,
            HttpServletRequest httpRequest
    ) {

        loginAttemptService.register(request.email());
        LoginResponse response = authService.login(request, httpRequest);
        loginAttemptService.clear(request.email());

        return ResponseEntity.ok(
                ApiResponse.<LoginResponse>builder()
                        .code("200")
                        .message("Login success")
                        .data(response)
                        .build()
        );
    }

    @GetMapping("/me")
    public ResponseEntity<ApiResponse<MeResponse>> me(
            Authentication authentication
    ) {

        UserPrincipal principal =
                (UserPrincipal) authentication.getPrincipal();

        User user = principal.getUser();

        MeResponse response =
                new MeResponse(
                        user.getId(),
                        user.getUsername(),
                        user.getEmail(),
                        principal.getRoles(),
                        principal.getPermissions()
                );

        return ResponseEntity.ok(
                ApiResponse.<MeResponse>builder()
                        .code("200")
                        .message("Success")
                        .data(response)
                        .build()
        );
    }

    /** A copy of everything Auth keeps about the signed-in user. */
    @GetMapping("/account/export")
    public ResponseEntity<ApiResponse<com.commerce.auth.dto.response.AccountExportResponse>> exportAccount(
            Authentication authentication
    ) {

        UserPrincipal principal = (UserPrincipal) authentication.getPrincipal();

        return ResponseEntity.ok(
                ApiResponse.<com.commerce.auth.dto.response.AccountExportResponse>builder()
                        .code("200")
                        .message("Success")
                        .data(accountService.export(principal.getUser().getId()))
                        .build()
        );
    }

    /** Deletes the signed-in user's account and all their data. Needs the password. */
    @PostMapping("/account/delete")
    public ResponseEntity<ApiResponse<Void>> deleteAccount(
            Authentication authentication,
            @RequestHeader(org.springframework.http.HttpHeaders.AUTHORIZATION) String authorization,
            @Valid @RequestBody DeleteAccountRequest request
    ) {

        UserPrincipal principal = (UserPrincipal) authentication.getPrincipal();
        // The same token is passed on to Career, so Career deletes only this user's data.
        String accessToken = authorization.substring("Bearer ".length());

        accountService.delete(principal.getUser().getId(), request.password(), accessToken);

        return ResponseEntity.ok(
                ApiResponse.<Void>builder()
                        .code("200")
                        .message("Account deleted")
                        .build()
        );
    }

    @PostMapping("/refresh")
    public ResponseEntity<ApiResponse<RefreshTokenResponse>> refresh(
            @Valid @RequestBody RefreshTokenRequest request, HttpServletRequest httpRequest
    ) {

        RefreshTokenResponse response =
                authService.refreshToken(request, httpRequest);


        return ResponseEntity.ok(
                ApiResponse.<RefreshTokenResponse>builder()
                        .code("200")
                        .message("Token refreshed successfully")
                        .data(response)
                        .build()
        );
    }

    @PostMapping("/logout")
    public ResponseEntity<ApiResponse<Void>> logout(
            Authentication authentication,
            @Valid @RequestBody LogoutRequest request
    ) {

        authService.logout(
                authentication,
                request
        );


        return ResponseEntity.ok(
                ApiResponse.<Void>builder()
                        .code("200")
                        .message("Logout successfully")
                        .build()
        );
    }

    @PostMapping("/logout-all")
    public ResponseEntity<ApiResponse<Void>> logoutAll(
            Authentication authentication
    ) {

        authService.logoutAll(authentication);

        return ResponseEntity.ok(
                ApiResponse.<Void>builder()
                        .code("200")
                        .message("All sessions revoked successfully")
                        .build()
        );
    }

}
