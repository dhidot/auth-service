package com.commerce.auth.dto.request;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record DeleteAccountRequest(
        @NotBlank(message = "Please enter your password")
        @Size(max = 100)
        String password
) {
    // Records print every field by default. Never print the password.
    @Override
    public String toString() {
        return "DeleteAccountRequest[redacted]";
    }
}
