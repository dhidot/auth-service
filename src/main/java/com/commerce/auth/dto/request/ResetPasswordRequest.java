package com.commerce.auth.dto.request;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record ResetPasswordRequest(
        @NotBlank
        @Pattern(regexp = "^[A-Za-z0-9_-]{43}$", message = "This reset link is invalid or has expired.")
        String token,

        // Same rules as RegisterRequest.password.
        @NotBlank(message = "Password is required")
        @Size(min = 8, max = 100,
                message = "Password must be between 8 and 100 characters")
        @Pattern(
                regexp = "^(?=.*[a-z])(?=.*[A-Z])(?=.*\\d).*$",
                message = "Password must contain uppercase, lowercase, and number"
        )
        String newPassword
) {
    // Records print every field by default. Never print the token or the password.
    @Override
    public String toString() {
        return "ResetPasswordRequest[redacted]";
    }
}
