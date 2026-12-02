package com.commerce.auth.dto.request;

import jakarta.validation.constraints.Size;

public record AdminOptionalReasonRequest(
        @Size(max = 500, message = "Reason must be at most 500 characters")
        String reason
) {
}
