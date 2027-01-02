package com.demo.modelschool.gateway.auth.internal.dto;

import java.util.List;

public record AuthTokenResponse(
        Integer userId,
        String email,
        String phoneNumber,
        List<String> roles,
        String accessToken,
        String refreshToken,
        long expiresIn
) {}
