package com.demo.modelschool.gateway.auth.internal.service;

import com.demo.modelschool.gateway.common.ApiException;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientResponseException;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

@Slf4j
@Component
public class SchoolAccountClient {

    private static final String INTERNAL_KEY_HEADER = "X-Internal-Key";

    private final RestClient restClient;
    private final String internalApiKey;

    public SchoolAccountClient(
            @Value("${school-service.base-url}") String baseUrl,
            @Value("${school-service.internal-api-key}") String internalApiKey
    ) {
        this.restClient = RestClient.builder().baseUrl(baseUrl).build();
        this.internalApiKey = internalApiKey;
    }

    public List<MatchedProfile> verifyAll(String email, String phoneNumber) {
        try {
            Map<String, Object> payload = new HashMap<>();
            if (email != null) {
                payload.put("email", email);
            }
            if (phoneNumber != null) {
                payload.put("phoneNumber", phoneNumber);
            }
            List<MatchedProfile> result = restClient.post()
                    .uri("/internal/accounts/verify-all")
                    .header(INTERNAL_KEY_HEADER, internalApiKey)
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(payload)
                    .retrieve()
                    .body(new ParameterizedTypeReference<>() {});
            return result == null ? List.of() : result;
        } catch (RestClientResponseException ex) {
            throw translateError(ex);
        } catch (ResourceAccessException ex) {
            log.error("School service unreachable during account verify-all", ex);
            throw ApiException.serviceUnavailable("SCHOOL_SERVICE_UNAVAILABLE",
                    "Unable to verify pre-enrolled record right now. Please try again later.");
        }
    }

    public void link(String userType, Integer profileId, Integer userId) {
        try {
            restClient.put()
                    .uri("/internal/accounts/link")
                    .header(INTERNAL_KEY_HEADER, internalApiKey)
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(Map.of("userType", userType, "profileId", profileId, "userId", userId))
                    .retrieve()
                    .toBodilessEntity();
        } catch (RestClientResponseException ex) {
            throw translateError(ex);
        } catch (ResourceAccessException ex) {
            log.error("School service unreachable during account link", ex);
            throw ApiException.serviceUnavailable("SCHOOL_SERVICE_UNAVAILABLE",
                    "Unable to link account right now. Please try again later.");
        }
    }

    public void unlink(String userType, Integer profileId, Integer userId) {
        try {
            restClient.put()
                    .uri("/internal/accounts/unlink")
                    .header(INTERNAL_KEY_HEADER, internalApiKey)
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(Map.of("userType", userType, "profileId", profileId, "userId", userId))
                    .retrieve()
                    .toBodilessEntity();
        } catch (RuntimeException ex) {
            log.warn("Best-effort unlink failed for {} profileId={} userId={}", userType, profileId, userId, ex);
        }
    }

    private ApiException translateError(RestClientResponseException ex) {
        HttpStatus status = HttpStatus.resolve(ex.getStatusCode().value());
        if (status == null) {
            status = HttpStatus.BAD_GATEWAY;
        }
        String body = ex.getResponseBodyAsString();
        if (status == HttpStatus.NOT_FOUND) {
            return ApiException.notFound("NOT_ENROLLED",
                    "No pre-enrolled record found matching the provided contact details.");
        }
        if (status == HttpStatus.CONFLICT) {
            if (body.contains("IDENTIFIER_MISMATCH")) {
                return ApiException.conflict("IDENTIFIER_MISMATCH",
                        "Provided email and phoneNumber do not match the same pre-enrolled record.");
            }
            return ApiException.conflict("ALREADY_REGISTERED",
                    "An account is already registered for this user. Please log in.");
        }
        return new ApiException(status, "SCHOOL_SERVICE_ERROR", "School service rejected the request.");
    }

    public record MatchedProfile(
            String userType,
            Integer profileId,
            String email,
            String phoneNumber,
            Integer userId
    ) {}
}
