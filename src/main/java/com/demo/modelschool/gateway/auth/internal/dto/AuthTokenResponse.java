package com.demo.modelschool.gateway.auth.internal.dto;

public record AuthTokenResponse(
        Integer userId,
        String email,
        String phoneNumber,
        String role,
        String accessToken,
        String refreshToken,
        long expiresIn
) {}
