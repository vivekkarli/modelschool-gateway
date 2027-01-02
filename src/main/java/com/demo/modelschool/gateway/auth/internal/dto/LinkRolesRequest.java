package com.demo.modelschool.gateway.auth.internal.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

@Schema(description = "Optional contact details for self-service role linking. If omitted, uses the logged-in user's stored email and phoneNumber.")
public record LinkRolesRequest(
        @Email(message = "email must be a valid email address")
        @Size(max = 150, message = "email must not exceed 150 characters")
        @Schema(example = "suresh.reddy@modelschool.edu")
        String email,

        @Pattern(regexp = "^[0-9+\\-\\s()]{7,20}$", message = "phoneNumber must be 7-20 valid phone characters")
        @Schema(example = "9845001003")
        String phoneNumber
) {}
