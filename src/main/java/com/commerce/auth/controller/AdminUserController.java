package com.commerce.auth.controller;

import com.commerce.auth.common.ApiResponse;
import com.commerce.auth.config.enums.AccountStatus;
import com.commerce.auth.dto.request.AdminOptionalReasonRequest;
import com.commerce.auth.dto.request.AdminReasonRequest;
import com.commerce.auth.dto.response.AdminAuditEventResponse;
import com.commerce.auth.dto.response.AdminUserResponse;
import com.commerce.auth.dto.response.PageResponse;
import com.commerce.auth.security.UserPrincipal;
import com.commerce.auth.service.AdminUserService;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.Size;
import lombok.RequiredArgsConstructor;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.UUID;

/** SecurityConfig also requires ROLE_ADMIN for everything under /api/admin. */
@RestController
@RequestMapping("/api/admin")
@RequiredArgsConstructor
public class AdminUserController {

    private final AdminUserService adminUserService;

    @GetMapping("/users")
    @PreAuthorize("hasAuthority('ADMIN_USER_READ')")
    public ResponseEntity<ApiResponse<PageResponse<AdminUserResponse>>> users(
            @RequestParam(required = false) @Size(max = 100) String query,
            @RequestParam(required = false) AccountStatus status,
            @RequestParam(defaultValue = "0") @Min(0) @Max(10_000) int page,
            @RequestParam(defaultValue = "20") @Min(1) @Max(100) int size
    ) {
        return ok(adminUserService.findUsers(query, status, page, size));
    }

    @GetMapping("/users/{userId}")
    @PreAuthorize("hasAuthority('ADMIN_USER_READ')")
    public ResponseEntity<ApiResponse<AdminUserResponse>> user(@PathVariable UUID userId) {
        return ok(adminUserService.getUser(userId));
    }

    @PostMapping("/users/{userId}/suspend")
    @PreAuthorize("hasAuthority('ADMIN_USER_UPDATE_STATUS')")
    public ResponseEntity<ApiResponse<AdminUserResponse>> suspend(
            @AuthenticationPrincipal UserPrincipal actor,
            @PathVariable UUID userId,
            @Valid @RequestBody AdminReasonRequest request
    ) {
        return ok(adminUserService.suspend(actor.getUser(), userId, request.reason()));
    }

    @PostMapping("/users/{userId}/reactivate")
    @PreAuthorize("hasAuthority('ADMIN_USER_UPDATE_STATUS')")
    public ResponseEntity<ApiResponse<AdminUserResponse>> reactivate(
            @AuthenticationPrincipal UserPrincipal actor,
            @PathVariable UUID userId,
            @Valid @RequestBody AdminReasonRequest request
    ) {
        return ok(adminUserService.reactivate(actor.getUser(), userId, request.reason()));
    }

    @PostMapping("/users/{userId}/revoke-sessions")
    @PreAuthorize("hasAuthority('ADMIN_SESSION_REVOKE')")
    public ResponseEntity<ApiResponse<Void>> revokeSessions(
            @AuthenticationPrincipal UserPrincipal actor,
            @PathVariable UUID userId,
            @Valid @RequestBody(required = false) AdminOptionalReasonRequest request
    ) {
        adminUserService.revokeSessions(actor.getUser(), userId, request == null ? null : request.reason());
        return ok(null);
    }

    @GetMapping("/audit")
    @PreAuthorize("hasAuthority('ADMIN_AUDIT_READ')")
    public ResponseEntity<ApiResponse<PageResponse<AdminAuditEventResponse>>> audit(
            @RequestParam(required = false) UUID targetUserId,
            @RequestParam(defaultValue = "0") @Min(0) @Max(10_000) int page,
            @RequestParam(defaultValue = "20") @Min(1) @Max(100) int size
    ) {
        return ok(adminUserService.findAuditEvents(targetUserId, page, size));
    }

    private static <T> ResponseEntity<ApiResponse<T>> ok(T data) {
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(ApiResponse.<T>builder().code("200").message("Success").data(data).build());
    }
}
