package com.demo.modelschool.gateway.auth.internal.dto;

import com.fasterxml.jackson.annotation.JsonIgnore;
import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

@Schema(description = "Signup payload for a pre-enrolled STUDENT, TEACHER, or GUARDIAN.")
public record SignupRequest(
        @NotBlank(message = "userType is required")
        @Pattern(regexp = "^(?i)(STUDENT|TEACHER|GUARDIAN|ADMIN)$", message = "userType must be STUDENT, TEACHER, or GUARDIAN")
        @Schema(example = "TEACHER")
        String userType,

        @Email(message = "email must be a valid email address")
        @Size(max = 150, message = "email must not exceed 150 characters")
        @Schema(example = "rajesh.sharma@modelschool.edu")
        String email,

        @Pattern(regexp = "^[0-9+\\-\\s()]{7,20}$", message = "phoneNumber must be 7-20 valid phone characters")
        @Schema(example = "9845001001")
        String phoneNumber,

        @NotBlank(message = "password is required")
        @Size(min = 8, max = 100, message = "password must be 8-100 characters")
        @Schema(example = "StrongPass@123")
        String password
) {
    @JsonIgnore
    @Schema(hidden = true)
    @AssertTrue(message = "at least one of email or phoneNumber is required")
    public boolean isContactProvided() {
        return (email != null && !email.isBlank()) || (phoneNumber != null && !phoneNumber.isBlank());
    }
}
