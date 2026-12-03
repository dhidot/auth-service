package com.commerce.auth.controller;

import com.commerce.auth.common.ApiResponse;
import com.commerce.auth.dto.request.TwoFactorCodeRequest;
import com.commerce.auth.security.UserPrincipal;
import com.commerce.auth.security.jwt.JwtAuthenticationFilter;
import com.commerce.auth.service.AdminTwoFactorService;
import com.commerce.auth.service.AdminTwoFactorService.Result;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestAttribute;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.UUID;

/** Reachable by an ADMIN before the second step; see SecurityConfig. */
@RestController
@RequestMapping("/api/admin/2fa")
@RequiredArgsConstructor
public class AdminTwoFactorController {

    private final AdminTwoFactorService service;

    @GetMapping
    public ResponseEntity<ApiResponse<AdminTwoFactorService.Status>> status(
            @AuthenticationPrincipal UserPrincipal admin,
            @RequestAttribute(name = JwtAuthenticationFilter.SESSION_ID, required = false) UUID sessionId
    ) {
        return reply(HttpStatus.OK, "Success", service.status(admin.getUser().getId(), sessionId));
    }

    @PostMapping("/setup")
    public ResponseEntity<ApiResponse<AdminTwoFactorService.Setup>> setup(
            @AuthenticationPrincipal UserPrincipal admin
    ) {
        return reply(HttpStatus.OK, "Success",
                service.setup(admin.getUser().getId(), admin.getUser().getEmail()));
    }

    @PostMapping("/confirm")
    public ResponseEntity<ApiResponse<List<String>>> confirm(
            @AuthenticationPrincipal UserPrincipal admin,
            @RequestAttribute(name = JwtAuthenticationFilter.SESSION_ID, required = false) UUID sessionId,
            @Valid @RequestBody TwoFactorCodeRequest request
    ) {
        var confirmation = service.confirm(admin.getUser().getId(), sessionId, request.code());
        return result(confirmation.result(), confirmation.recoveryCodes());
    }

    @PostMapping("/verify")
    public ResponseEntity<ApiResponse<Void>> verify(
            @AuthenticationPrincipal UserPrincipal admin,
            @RequestAttribute(name = JwtAuthenticationFilter.SESSION_ID, required = false) UUID sessionId,
            @Valid @RequestBody TwoFactorCodeRequest request
    ) {
        return result(service.verify(admin.getUser().getId(), sessionId, request.code()), null);
    }

    private static <T> ResponseEntity<ApiResponse<T>> result(Result result, T data) {
        return switch (result) {
            case OK -> reply(HttpStatus.OK, "Success", data);
            case WRONG_CODE -> reply(HttpStatus.BAD_REQUEST, "Wrong code", null);
            case LOCKED -> reply(HttpStatus.TOO_MANY_REQUESTS, "Too many wrong codes", null);
        };
    }

    private static <T> ResponseEntity<ApiResponse<T>> reply(HttpStatus status, String message, T data) {
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore())
                .body(ApiResponse.<T>builder().code(String.valueOf(status.value()))
                        .message(message).data(data).build());
    }
}
