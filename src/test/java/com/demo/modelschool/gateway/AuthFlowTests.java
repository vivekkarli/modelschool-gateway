package com.demo.modelschool.gateway;

import com.demo.modelschool.gateway.auth.internal.service.NotificationSender;
import com.demo.modelschool.gateway.auth.internal.service.SchoolAccountClient;
import com.demo.modelschool.gateway.auth.internal.service.SchoolAccountClient.VerifiedProfile;
import com.demo.modelschool.gateway.common.ApiException;
import com.jayway.jsonpath.JsonPath;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.transaction.annotation.Transactional;

import java.util.concurrent.atomic.AtomicReference;

import static org.hamcrest.Matchers.containsString;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@Transactional
class AuthFlowTests {

    @Autowired
    private MockMvc mockMvc;

    @MockitoBean
    private SchoolAccountClient schoolAccountClient;

    @MockitoBean
    private NotificationSender notificationSender;

    @Test
    void jwksEndpointReturnsPublicRsaKey() throws Exception {
        mockMvc.perform(get("/.well-known/jwks.json"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.keys[0].kty").value("RSA"))
                .andExpect(jsonPath("$.keys[0].kid").value("modelschool-rsa-1"));
    }

    @Test
    void fullSignupLoginRefreshChangePasswordLogoutFlow() throws Exception {
        when(schoolAccountClient.verify("TEACHER", "rajesh.sharma@modelschool.edu", null))
                .thenReturn(new VerifiedProfile(1, "rajesh.sharma@modelschool.edu", "9845001001"));

        // ADMIN signup forbidden
        mockMvc.perform(post("/auth/signup")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                { "userType": "ADMIN", "email": "hacker@example.com", "password": "StrongPassword@1" }
                                """))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("ADMIN_SIGNUP_FORBIDDEN"));

        // Signup with email only copies both email & phoneNumber from school service
        MvcResult signupResult = mockMvc.perform(post("/auth/signup")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                { "userType": "TEACHER", "email": "rajesh.sharma@modelschool.edu", "password": "StrongPassword@1" }
                                """))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.email").value("rajesh.sharma@modelschool.edu"))
                .andExpect(jsonPath("$.phoneNumber").value("9845001001"))
                .andExpect(jsonPath("$.role").value("TEACHER"))
                .andExpect(jsonPath("$.accessToken").isNotEmpty())
                .andExpect(jsonPath("$.refreshToken").isNotEmpty())
                .andReturn();

        String initialRefresh = JsonPath.read(signupResult.getResponse().getContentAsString(), "$.refreshToken");

        // Login with phone number works immediately (formatted phone normalized)
        MvcResult loginResult = mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                { "identifier": "98450-01001", "password": "StrongPassword@1" }
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.role").value("TEACHER"))
                .andReturn();
        String accessToken = JsonPath.read(loginResult.getResponse().getContentAsString(), "$.accessToken");

        // Refresh rotates token
        MvcResult refreshResult = mockMvc.perform(post("/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                { "refreshToken": "%s" }
                                """.formatted(initialRefresh)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").isNotEmpty())
                .andReturn();
        String rotatedRefresh = JsonPath.read(refreshResult.getResponse().getContentAsString(), "$.refreshToken");

        // Old refresh token is now revoked
        mockMvc.perform(post("/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                { "refreshToken": "%s" }
                                """.formatted(initialRefresh)))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("INVALID_REFRESH_TOKEN"));

        // Change password requires JWT
        mockMvc.perform(post("/auth/change-password")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                { "currentPassword": "StrongPassword@1", "newPassword": "NewStrongPassword@2" }
                                """))
                .andExpect(status().isUnauthorized());

        // Change password revokes rotated refresh token and issues new pair
        MvcResult changedResult = mockMvc.perform(post("/auth/change-password")
                        .header("Authorization", "Bearer " + accessToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                { "currentPassword": "StrongPassword@1", "newPassword": "NewStrongPassword@2" }
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").isNotEmpty())
                .andReturn();
        String postChangeRefresh = JsonPath.read(changedResult.getResponse().getContentAsString(), "$.refreshToken");

        mockMvc.perform(post("/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                { "refreshToken": "%s" }
                                """.formatted(rotatedRefresh)))
                .andExpect(status().isUnauthorized());

        // Logout revokes current refresh token
        mockMvc.perform(post("/auth/logout")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                { "refreshToken": "%s" }
                                """.formatted(postChangeRefresh)))
                .andExpect(status().isNoContent());

        mockMvc.perform(post("/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                { "refreshToken": "%s" }
                                """.formatted(postChangeRefresh)))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void forgotAndResetPasswordFlowWithAntiEnumeration() throws Exception {
        // Unknown account still returns generic 200 OK
        mockMvc.perform(post("/auth/forgot-password")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                { "identifier": "nobody@example.com" }
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message", containsString("If an account exists")));

        AtomicReference<String> capturedToken = new AtomicReference<>();
        doAnswer(inv -> {
            capturedToken.set(inv.getArgument(1));
            return null;
        }).when(notificationSender).sendPasswordResetToken(anyString(), anyString());

        // Trigger reset for bootstrapped ADMIN account
        mockMvc.perform(post("/auth/forgot-password")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                { "identifier": "admin@modelschool.edu" }
                                """))
                .andExpect(status().isOk());

        // Reset password
        mockMvc.perform(post("/auth/reset-password")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                { "token": "%s", "newPassword": "ResetAdminPassword@9" }
                                """.formatted(capturedToken.get())))
                .andExpect(status().isNoContent());

        // Reuse of single-use token -> 400
        mockMvc.perform(post("/auth/reset-password")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                { "token": "%s", "newPassword": "AnotherPassword@9" }
                                """.formatted(capturedToken.get())))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("INVALID_RESET_TOKEN"));

        // Old password fails, new password works
        mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                { "identifier": "admin@modelschool.edu", "password": "Admin@12345" }
                                """))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                { "identifier": "admin@modelschool.edu", "password": "ResetAdminPassword@9" }
                                """))
                .andExpect(status().isOk());
    }

    @Test
    void signupRollsBackUserIfDownstreamLinkFails() throws Exception {
        when(schoolAccountClient.verify(any(), any(), any()))
                .thenReturn(new VerifiedProfile(77, "rollback@modelschool.edu", "9999988888"));
        doThrow(ApiException.conflict("ALREADY_REGISTERED", "already linked"))
                .when(schoolAccountClient).link(any(), anyInt(), anyInt());

        mockMvc.perform(post("/auth/signup")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                { "userType": "STUDENT", "email": "rollback@modelschool.edu", "password": "StrongPassword@1" }
                                """))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("ALREADY_REGISTERED"));

        // Compensating rollback deleted the app_user, so login fails with 401
        mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                { "identifier": "rollback@modelschool.edu", "password": "StrongPassword@1" }
                                """))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void apiRouteRequiresValidJwtAtGateway() throws Exception {
        mockMvc.perform(get("/api/v1/enrolments"))
                .andExpect(status().isUnauthorized());
    }
}
