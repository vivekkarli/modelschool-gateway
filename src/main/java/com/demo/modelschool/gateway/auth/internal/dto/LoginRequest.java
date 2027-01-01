package com.demo.modelschool.gateway.auth.internal.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record LoginRequest(
        @NotBlank(message = "identifier (email or phoneNumber) is required")
        @Size(max = 150)
        @Schema(example = "admin@modelschool.edu")
        String identifier,

        @NotBlank(message = "password is required")
        @Schema(example = "Admin@12345")
        String password
) {}
