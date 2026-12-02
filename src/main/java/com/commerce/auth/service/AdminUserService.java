package com.commerce.auth.service;

import com.commerce.auth.config.enums.AccountStatus;
import com.commerce.auth.config.enums.AuditAction;
import com.commerce.auth.config.enums.RoleName;
import com.commerce.auth.dto.response.AdminAuditEventResponse;
import com.commerce.auth.dto.response.AdminUserResponse;
import com.commerce.auth.dto.response.PageResponse;
import com.commerce.auth.entity.AdminAuditEvent;
import com.commerce.auth.entity.User;
import com.commerce.auth.exception.ConflictException;
import com.commerce.auth.exception.ResourceNotFoundException;
import com.commerce.auth.repository.AdminAuditEventRepository;
import com.commerce.auth.repository.RefreshTokenRepository;
import com.commerce.auth.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.util.Locale;
import java.util.UUID;

/**
 * Account administration for the CMS. Every change and its audit event
 * share one transaction: if the event cannot be saved, nothing changes.
 */
@Service
@RequiredArgsConstructor
public class AdminUserService {

    private final UserRepository userRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final AdminAuditEventRepository auditRepository;
    private final TokenRevocationService tokenRevocationService;
    private final Clock clock;

    @Transactional(readOnly = true)
    public PageResponse<AdminUserResponse> findUsers(String query, AccountStatus status, int page, int size) {
        Sort sort = Sort.by(Sort.Order.desc("createdAt"), Sort.Order.asc("id"));
        return PageResponse.from(userRepository.searchForAdmin(
                likePattern(query), status, PageRequest.of(page, size, sort)));
    }

    @Transactional(readOnly = true)
    public AdminUserResponse getUser(UUID userId) {
        return userRepository.findForAdmin(userId).orElseThrow(AdminUserService::userNotFound);
    }

    @Transactional(readOnly = true)
    public PageResponse<AdminAuditEventResponse> findAuditEvents(UUID targetUserId, int page, int size) {
        Sort sort = Sort.by(Sort.Order.desc("createdAt"), Sort.Order.asc("id"));
        PageRequest pageable = PageRequest.of(page, size, sort);
        Page<AdminAuditEvent> events = targetUserId == null
                ? auditRepository.findAll(pageable)
                : auditRepository.findByTargetUserId(targetUserId, pageable);
        return PageResponse.from(events.map(AdminAuditEventResponse::from));
    }

    @Transactional
    public AdminUserResponse suspend(User actor, UUID userId, String reason) {
        User target = lockTarget(userId);
        if (target.getAccountStatus() != AccountStatus.ACTIVE) {
            throw new ConflictException("Only active accounts can be suspended");
        }
        target.setAccountStatus(AccountStatus.SUSPENDED);
        target.setEnabled(false);
        record(actor, AuditAction.USER_SUSPENDED, target, reason);
        revokeEverySession(userId);
        return getUser(userId);
    }

    @Transactional
    public AdminUserResponse reactivate(User actor, UUID userId, String reason) {
        User target = lockTarget(userId);
        // An unverified email must not be skipped by an administrator.
        if (target.getAccountStatus() != AccountStatus.SUSPENDED
                || !Boolean.TRUE.equals(target.getEmailVerified())) {
            throw new ConflictException("Only suspended accounts with a verified email can be reactivated");
        }
        target.setAccountStatus(AccountStatus.ACTIVE);
        target.setEnabled(true);
        record(actor, AuditAction.USER_REACTIVATED, target, reason);
        userRepository.flush();
        return getUser(userId);
    }

    @Transactional
    public void revokeSessions(User actor, UUID userId, String reason) {
        User target = lockTarget(userId);
        record(actor, AuditAction.ALL_SESSIONS_REVOKED, target, reason);
        revokeEverySession(userId);
    }

    /** Locks the row so two administrators cannot change it at once. */
    private User lockTarget(UUID userId) {
        User target = userRepository.findByIdForUpdate(userId).orElseThrow(AdminUserService::userNotFound);
        boolean isAdmin = target.getRoles().stream().anyMatch(role -> role.getName() == RoleName.ADMIN);
        if (isAdmin) {
            // Also covers the actor's own account.
            throw new ConflictException("Administrator accounts cannot be changed here");
        }
        return target;
    }

    private void revokeEverySession(UUID userId) {
        // Flushes pending changes first, then clears the persistence context.
        if (userRepository.incrementTokenVersion(userId) != 1) {
            throw new IllegalStateException("Failed to invalidate user sessions");
        }
        refreshTokenRepository.revokeAllActiveByUserId(userId);
        tokenRevocationService.revokeAllForUser(userId);
    }

    private void record(User actor, AuditAction action, User target, String reason) {
        auditRepository.save(AdminAuditEvent.builder()
                .actorUserId(actor.getId())
                .actorUsername(actor.getUsername())
                .action(action)
                .targetUserId(target.getId())
                .targetUsername(target.getUsername())
                .reason(reason == null || reason.isBlank() ? null : reason.trim())
                .createdAt(clock.instant())
                .build());
    }

    /** Escapes LIKE wildcards so "_" and "%" are searched literally. */
    private static String likePattern(String query) {
        if (query == null || query.isBlank()) {
            return "%";
        }
        String escaped = query.trim().toLowerCase(Locale.ROOT)
                .replace("!", "!!").replace("%", "!%").replace("_", "!_");
        return "%" + escaped + "%";
    }

    private static ResourceNotFoundException userNotFound() {
        return new ResourceNotFoundException("User not found");
    }
}
