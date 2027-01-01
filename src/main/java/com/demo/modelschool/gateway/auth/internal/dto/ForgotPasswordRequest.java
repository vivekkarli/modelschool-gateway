package com.demo.modelschool.gateway.auth.internal.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record ForgotPasswordRequest(
        @NotBlank(message = "identifier (email or phoneNumber) is required")
        @Size(max = 150)
        @Schema(example = "rajesh.sharma@modelschool.edu")
        String identifier
) {}
