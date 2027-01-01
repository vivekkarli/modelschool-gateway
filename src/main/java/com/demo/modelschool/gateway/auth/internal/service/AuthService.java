package com.demo.modelschool.gateway.auth.internal.service;

import com.demo.modelschool.gateway.auth.internal.dto.AuthTokenResponse;
import com.demo.modelschool.gateway.auth.internal.dto.ChangePasswordRequest;
import com.demo.modelschool.gateway.auth.internal.dto.ForgotPasswordRequest;
import com.demo.modelschool.gateway.auth.internal.dto.LoginRequest;
import com.demo.modelschool.gateway.auth.internal.dto.MessageResponse;
import com.demo.modelschool.gateway.auth.internal.dto.RefreshTokenRequest;
import com.demo.modelschool.gateway.auth.internal.dto.ResetPasswordRequest;
import com.demo.modelschool.gateway.auth.internal.dto.SignupRequest;
import com.demo.modelschool.gateway.auth.internal.entity.AppUser;
import com.demo.modelschool.gateway.auth.internal.entity.PasswordResetToken;
import com.demo.modelschool.gateway.auth.internal.entity.RefreshToken;
import com.demo.modelschool.gateway.auth.internal.repository.AppUserRepository;
import com.demo.modelschool.gateway.auth.internal.repository.PasswordResetTokenRepository;
import com.demo.modelschool.gateway.auth.internal.repository.RefreshTokenRepository;
import com.demo.modelschool.gateway.auth.internal.service.SchoolAccountClient.VerifiedProfile;
import com.demo.modelschool.gateway.common.ApiException;
import com.demo.modelschool.gateway.auth.internal.util.ContactNormalizer;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Optional;

@Service
@RequiredArgsConstructor
public class AuthService {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String FORGOT_PASSWORD_ACK =
            "If an account exists for the provided email or phone number, password reset instructions have been sent.";

    private final AppUserRepository appUserRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final PasswordResetTokenRepository passwordResetTokenRepository;
    private final SchoolAccountClient schoolAccountClient;
    private final NotificationSender notificationSender;
    private final PasswordEncoder passwordEncoder;
    private final JwtEncoder jwtEncoder;

    @Value("${auth.issuer}")
    private String issuer;

    @Value("${auth.access-token-ttl}")
    private Duration accessTokenTtl;

    @Value("${auth.refresh-token-ttl}")
    private Duration refreshTokenTtl;

    @Value("${auth.reset-token-ttl}")
    private Duration resetTokenTtl;

    public AuthTokenResponse signup(SignupRequest request) {
        String role = request.userType().trim().toUpperCase(Locale.ROOT);
        if ("ADMIN".equals(role)) {
            throw ApiException.forbidden("ADMIN_SIGNUP_FORBIDDEN",
                    "ADMIN accounts cannot be created via public signup.");
        }

        String normEmail = ContactNormalizer.normalizeEmail(request.email());
        String normPhone = ContactNormalizer.normalizePhone(request.phoneNumber());

        VerifiedProfile verified = schoolAccountClient.verify(role, normEmail, normPhone);

        String finalEmail = ContactNormalizer.normalizeEmail(verified.email());
        String finalPhone = ContactNormalizer.normalizePhone(verified.phoneNumber());

        if (finalEmail != null && appUserRepository.findByEmail(finalEmail).isPresent()) {
            throw ApiException.conflict("ALREADY_REGISTERED",
                    "An account is already registered with this email. Please log in.");
        }
        if (finalPhone != null && appUserRepository.findByPhoneNumber(finalPhone).isPresent()) {
            throw ApiException.conflict("ALREADY_REGISTERED",
                    "An account is already registered with this phone number. Please log in.");
        }

        AppUser user = new AppUser();
        user.setEmail(finalEmail);
        user.setPhoneNumber(finalPhone);
        user.setPasswordHash(passwordEncoder.encode(request.password()));
        user.setRole(role);
        user.setEnabled(true);
        user = appUserRepository.saveAndFlush(user);

        try {
            schoolAccountClient.link(role, verified.profileId(), user.getId());
        } catch (RuntimeException ex) {
            // Compensating rollback so no orphan app_user remains if downstream link fails
            appUserRepository.deleteById(user.getId());
            throw ex;
        }

        return issueTokens(user);
    }

    @Transactional
    public AuthTokenResponse login(LoginRequest request) {
        AppUser user = findByIdentifier(request.identifier())
                .orElseThrow(() -> ApiException.unauthorized("INVALID_CREDENTIALS",
                        "Invalid username or password."));

        if (!user.isEnabled()) {
            throw ApiException.forbidden("ACCOUNT_DISABLED", "Account is disabled.");
        }
        if (!passwordEncoder.matches(request.password(), user.getPasswordHash())) {
            throw ApiException.unauthorized("INVALID_CREDENTIALS", "Invalid username or password.");
        }

        return issueTokens(user);
    }

    @Transactional
    public AuthTokenResponse refresh(RefreshTokenRequest request) {
        String hash = sha256Hex(request.refreshToken());
        RefreshToken token = refreshTokenRepository.findByTokenHash(hash)
                .orElseThrow(() -> ApiException.unauthorized("INVALID_REFRESH_TOKEN", "Invalid refresh token."));

        if (token.isRevoked() || token.getExpiresAt().isBefore(LocalDateTime.now())) {
            throw ApiException.unauthorized("INVALID_REFRESH_TOKEN", "Refresh token is expired or revoked.");
        }

        AppUser user = appUserRepository.findById(token.getUserId())
                .orElseThrow(() -> ApiException.unauthorized("INVALID_REFRESH_TOKEN", "User no longer exists."));
        if (!user.isEnabled()) {
            throw ApiException.forbidden("ACCOUNT_DISABLED", "Account is disabled.");
        }

        token.setRevoked(true);
        refreshTokenRepository.save(token);
        return issueTokens(user);
    }

    @Transactional
    public void logout(RefreshTokenRequest request) {
        String hash = sha256Hex(request.refreshToken());
        refreshTokenRepository.findByTokenHash(hash).ifPresent(rt -> {
            rt.setRevoked(true);
            refreshTokenRepository.save(rt);
        });
    }

    @Transactional
    public AuthTokenResponse changePassword(Integer userId, ChangePasswordRequest request) {
        AppUser user = appUserRepository.findById(userId)
                .orElseThrow(() -> ApiException.notFound("USER_NOT_FOUND", "User account not found."));

        if (!passwordEncoder.matches(request.currentPassword(), user.getPasswordHash())) {
            throw ApiException.unauthorized("INVALID_CURRENT_PASSWORD", "Current password is incorrect.");
        }
        if (request.currentPassword().equals(request.newPassword())) {
            throw ApiException.unprocessable("PASSWORD_REUSE",
                    "New password must be different from current password.");
        }

        user.setPasswordHash(passwordEncoder.encode(request.newPassword()));
        appUserRepository.saveAndFlush(user);

        refreshTokenRepository.revokeAllForUser(user.getId());
        return issueTokens(user);
    }

    @Transactional
    public MessageResponse forgotPassword(ForgotPasswordRequest request) {
        findByIdentifier(request.identifier()).filter(AppUser::isEnabled).ifPresent(user -> {
            LocalDateTime now = LocalDateTime.now();
            passwordResetTokenRepository.invalidateUnusedForUser(user.getId(), now);

            String rawToken = "rst_" + randomOpaqueToken();
            PasswordResetToken resetToken = new PasswordResetToken();
            resetToken.setUserId(user.getId());
            resetToken.setTokenHash(sha256Hex(rawToken));
            resetToken.setExpiresAt(now.plus(resetTokenTtl));
            passwordResetTokenRepository.save(resetToken);

            notificationSender.sendPasswordResetToken(user.primaryIdentifier(), rawToken);
        });
        return new MessageResponse(FORGOT_PASSWORD_ACK);
    }

    @Transactional
    public void resetPassword(ResetPasswordRequest request) {
        String hash = sha256Hex(request.token());
        LocalDateTime now = LocalDateTime.now();
        PasswordResetToken resetToken = passwordResetTokenRepository.findByTokenHash(hash)
                .orElseThrow(() -> ApiException.badRequest("INVALID_RESET_TOKEN", "Invalid or expired reset token."));

        if (resetToken.getUsedAt() != null || resetToken.getExpiresAt().isBefore(now)) {
            throw ApiException.badRequest("INVALID_RESET_TOKEN", "Invalid or expired reset token.");
        }

        AppUser user = appUserRepository.findById(resetToken.getUserId())
                .orElseThrow(() -> ApiException.badRequest("INVALID_RESET_TOKEN", "Invalid reset token."));

        user.setPasswordHash(passwordEncoder.encode(request.newPassword()));
        appUserRepository.saveAndFlush(user);

        resetToken.setUsedAt(now);
        passwordResetTokenRepository.save(resetToken);
        refreshTokenRepository.revokeAllForUser(user.getId());
    }

    private Optional<AppUser> findByIdentifier(String rawIdentifier) {
        if (rawIdentifier == null || rawIdentifier.isBlank()) {
            return Optional.empty();
        }
        String trimmed = rawIdentifier.trim();
        if (trimmed.contains("@")) {
            return appUserRepository.findByEmail(ContactNormalizer.normalizeEmail(trimmed));
        }
        return appUserRepository.findByPhoneNumber(ContactNormalizer.normalizePhone(trimmed));
    }

    private AuthTokenResponse issueTokens(AppUser user) {
        Instant now = Instant.now();
        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer(issuer)
                .subject(user.primaryIdentifier())
                .issuedAt(now)
                .expiresAt(now.plus(accessTokenTtl))
                .claim("uid", user.getId())
                .claim("role", user.getRole())
                .build();
        String accessToken = jwtEncoder.encode(JwtEncoderParameters.from(claims)).getTokenValue();

        String rawRefresh = "rt_" + randomOpaqueToken();
        RefreshToken refreshToken = new RefreshToken();
        refreshToken.setUserId(user.getId());
        refreshToken.setTokenHash(sha256Hex(rawRefresh));
        refreshToken.setExpiresAt(LocalDateTime.now().plus(refreshTokenTtl));
        refreshToken.setRevoked(false);
        refreshTokenRepository.save(refreshToken);

        return new AuthTokenResponse(
                user.getId(),
                user.getEmail(),
                user.getPhoneNumber(),
                user.getRole(),
                accessToken,
                rawRefresh,
                accessTokenTtl.toSeconds()
        );
    }

    private String randomOpaqueToken() {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private String sha256Hex(String value) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(md.digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 not available", ex);
        }
    }
}
