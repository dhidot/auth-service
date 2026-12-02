package com.commerce.auth.repository;

/*
@Author Didot
Created on 25/07/2026
@Last Modified on 25/07/2026 22:05
Version 1.0
*/

import com.commerce.auth.config.enums.AccountStatus;
import com.commerce.auth.config.enums.RoleName;
import com.commerce.auth.dto.response.AdminUserResponse;
import com.commerce.auth.entity.User;
import jakarta.persistence.LockModeType;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.*;
import org.springframework.data.repository.query.Param;

import java.util.Optional;
import java.util.UUID;

public interface UserRepository extends JpaRepository<User, UUID> {

    @EntityGraph(attributePaths = {
            "roles",
            "roles.permissions"
    })
    Optional<User> findByEmail(String email);

    @EntityGraph(attributePaths = {
            "roles",
            "roles.permissions"
    })
    Optional<User> findByUsername(String username);

    @EntityGraph(attributePaths = {
            "roles",
            "roles.permissions"
    })
    Optional<User> findWithAuthoritiesById(UUID id);

    boolean existsByEmail(String email);

    boolean existsByUsername(String username);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("""
        SELECT u
        FROM User u
        WHERE u.id = :userId
        """)
    Optional<User> findByIdForUpdate(
            @Param("userId") UUID userId
    );

    @Modifying(flushAutomatically = true, clearAutomatically = true)
    @Query("""
        UPDATE User u
        SET u.tokenVersion = u.tokenVersion + 1
        WHERE u.id = :userId
        """)
    int incrementTokenVersion(@Param("userId") UUID userId);

    @EntityGraph(attributePaths = {
            "roles",
            "roles.permissions"
    })
    @Query("""
        SELECT u
        FROM User u
        WHERE u.username = :username
        """)
    Optional<User> findByUsernameWithAuthorities(
            @Param("username") String username
    );

    boolean existsByRoles_Name(RoleName name);

    @Query("""
        SELECT new com.commerce.auth.dto.response.AdminUserResponse(
            u.id, u.username, u.email, r.name,
            u.accountStatus, u.emailVerified, u.createdAt)
        FROM User u
        LEFT JOIN u.roles r
        WHERE u.id = :userId
        """)
    Optional<AdminUserResponse> findForAdmin(@Param("userId") UUID userId);

    /** One row per user: the database allows a single role per user. */
    @Query(value = """
        SELECT new com.commerce.auth.dto.response.AdminUserResponse(
            u.id, u.username, u.email, r.name,
            u.accountStatus, u.emailVerified, u.createdAt)
        FROM User u
        LEFT JOIN u.roles r
        WHERE (:status IS NULL OR u.accountStatus = :status)
          AND (LOWER(u.email) LIKE :pattern ESCAPE '!'
               OR LOWER(u.username) LIKE :pattern ESCAPE '!')
        """, countQuery = """
        SELECT COUNT(u)
        FROM User u
        WHERE (:status IS NULL OR u.accountStatus = :status)
          AND (LOWER(u.email) LIKE :pattern ESCAPE '!'
               OR LOWER(u.username) LIKE :pattern ESCAPE '!')
        """)
    Page<AdminUserResponse> searchForAdmin(
            @Param("pattern") String pattern,
            @Param("status") AccountStatus status,
            Pageable pageable
    );
}
