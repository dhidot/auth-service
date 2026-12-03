package com.commerce.auth.dto.request;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record TwoFactorCodeRequest(
        @NotBlank(message = "Code is required")
        @Size(max = 40, message = "Code is too long")
        String code
) {
}
