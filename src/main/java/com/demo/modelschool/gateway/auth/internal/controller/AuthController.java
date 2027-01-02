package com.demo.modelschool.gateway.auth.internal.controller;

import com.demo.modelschool.gateway.auth.internal.dto.AuthTokenResponse;
import com.demo.modelschool.gateway.auth.internal.dto.ChangePasswordRequest;
import com.demo.modelschool.gateway.auth.internal.dto.ForgotPasswordRequest;
import com.demo.modelschool.gateway.auth.internal.dto.LinkRolesRequest;
import com.demo.modelschool.gateway.auth.internal.dto.LoginRequest;
import com.demo.modelschool.gateway.auth.internal.dto.MessageResponse;
import com.demo.modelschool.gateway.auth.internal.dto.RefreshTokenRequest;
import com.demo.modelschool.gateway.auth.internal.dto.ResetPasswordRequest;
import com.demo.modelschool.gateway.auth.internal.dto.SignupRequest;
import com.demo.modelschool.gateway.auth.internal.service.AuthService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/auth")
@RequiredArgsConstructor
@Tag(name = "Authentication", description = "Auto-link signup, login, token refresh, logout, self-service role linking, and password management")
public class AuthController {

    private final AuthService authService;

    @PostMapping(value = "/signup", consumes = MediaType.APPLICATION_JSON_VALUE, produces = MediaType.APPLICATION_JSON_VALUE)
    @Operation(summary = "Sign up a pre-enrolled user (auto-links all matching roles)",
            description = "Checks STUDENT, TEACHER, and GUARDIAN profiles matching email or phoneNumber in modelschool-demo, creates one login, and links all matched profiles.")
    public ResponseEntity<AuthTokenResponse> signup(@Valid @RequestBody SignupRequest request) {
        return ResponseEntity.status(HttpStatus.CREATED).body(authService.signup(request));
    }

    @PostMapping(value = "/roles/link", produces = MediaType.APPLICATION_JSON_VALUE)
    @Operation(summary = "Link newly added school profile role(s) (authenticated)",
            description = "Finds any newly added unlinked STUDENT/TEACHER/GUARDIAN profiles matching the caller's contact details (or supplied email/phoneNumber), links them to this account, and returns fresh tokens with updated roles.")
    public AuthTokenResponse linkRoles(
            @AuthenticationPrincipal Jwt jwt,
            @Valid @RequestBody(required = false) LinkRolesRequest request
    ) {
        Number uid = jwt.getClaim("uid");
        return authService.linkAdditionalRoles(uid.intValue(), request);
    }

    @PostMapping(value = "/login", consumes = MediaType.APPLICATION_JSON_VALUE, produces = MediaType.APPLICATION_JSON_VALUE)
    @Operation(summary = "Log in with email or phone number")
    public AuthTokenResponse login(@Valid @RequestBody LoginRequest request) {
        return authService.login(request);
    }

    @PostMapping(value = "/refresh", consumes = MediaType.APPLICATION_JSON_VALUE, produces = MediaType.APPLICATION_JSON_VALUE)
    @Operation(summary = "Rotate refresh token and issue a new access token")
    public AuthTokenResponse refresh(@Valid @RequestBody RefreshTokenRequest request) {
        return authService.refresh(request);
    }

    @PostMapping(value = "/logout", consumes = MediaType.APPLICATION_JSON_VALUE)
    @Operation(summary = "Revoke refresh token")
    public ResponseEntity<Void> logout(@Valid @RequestBody RefreshTokenRequest request) {
        authService.logout(request);
        return ResponseEntity.noContent().build();
    }

    @PostMapping(value = "/change-password", consumes = MediaType.APPLICATION_JSON_VALUE, produces = MediaType.APPLICATION_JSON_VALUE)
    @Operation(summary = "Change password (authenticated)", description = "Verifies currentPassword, updates password, revokes old refresh tokens, and returns a fresh token pair.")
    public AuthTokenResponse changePassword(
            @AuthenticationPrincipal Jwt jwt,
            @Valid @RequestBody ChangePasswordRequest request
    ) {
        Number uid = jwt.getClaim("uid");
        return authService.changePassword(uid.intValue(), request);
    }

    @PostMapping(value = "/forgot-password", consumes = MediaType.APPLICATION_JSON_VALUE, produces = MediaType.APPLICATION_JSON_VALUE)
    @Operation(summary = "Request a password reset token", description = "Always returns a generic 200 response to prevent user enumeration.")
    public MessageResponse forgotPassword(@Valid @RequestBody ForgotPasswordRequest request) {
        return authService.forgotPassword(request);
    }

    @PostMapping(value = "/reset-password", consumes = MediaType.APPLICATION_JSON_VALUE)
    @Operation(summary = "Reset password using a single-use token")
    public ResponseEntity<Void> resetPassword(@Valid @RequestBody ResetPasswordRequest request) {
        authService.resetPassword(request);
        return ResponseEntity.noContent().build();
    }
}
