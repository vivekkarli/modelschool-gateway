package com.demo.modelschool.gateway;

import com.demo.modelschool.gateway.auth.internal.service.NotificationSender;
import com.demo.modelschool.gateway.auth.internal.service.SchoolAccountClient;
import com.demo.modelschool.gateway.auth.internal.service.SchoolAccountClient.MatchedProfile;
import com.demo.modelschool.gateway.common.ApiException;
import com.jayway.jsonpath.JsonPath;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsString;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.verify;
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
        when(schoolAccountClient.verifyAll("rajesh.sharma@modelschool.edu", null))
                .thenReturn(List.of(new MatchedProfile("TEACHER", 1, "rajesh.sharma@modelschool.edu", "9845001001", null)));

        // Signup requires no userType and copies both email & phoneNumber from school service
        MvcResult signupResult = mockMvc.perform(post("/auth/signup")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                { "email": "rajesh.sharma@modelschool.edu", "password": "StrongPassword@1" }
                                """))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.email").value("rajesh.sharma@modelschool.edu"))
                .andExpect(jsonPath("$.phoneNumber").value("9845001001"))
                .andExpect(jsonPath("$.roles", contains("TEACHER")))
                .andExpect(jsonPath("$.accessToken").isNotEmpty())
                .andExpect(jsonPath("$.refreshToken").isNotEmpty())
                .andReturn();

        String initialRefresh = JsonPath.read(signupResult.getResponse().getContentAsString(), "$.refreshToken");

        // Login with formatted phone number works immediately
        MvcResult loginResult = mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                { "identifier": "98450-01001", "password": "StrongPassword@1" }
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.roles", contains("TEACHER")))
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

        // Old refresh token is revoked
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
    void sureshAutoLinksAllMatchingRolesOnSingleSignup() throws Exception {
        when(schoolAccountClient.verifyAll("suresh.reddy@modelschool.edu", null))
                .thenReturn(List.of(
                        new MatchedProfile("STUDENT", 20, "suresh.reddy@modelschool.edu", "9845001003", null),
                        new MatchedProfile("TEACHER", 3, "suresh.reddy@modelschool.edu", "9845001003", null),
                        new MatchedProfile("GUARDIAN", 10, "suresh.reddy@modelschool.edu", "9845001003", null)
                ));

        // 1. One signup, no userType -> links STUDENT, TEACHER, and GUARDIAN
        MvcResult signup = mockMvc.perform(post("/auth/signup")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                { "email": "suresh.reddy@modelschool.edu", "password": "SureshPassword@1" }
                                """))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.roles", contains("GUARDIAN", "STUDENT", "TEACHER")))
                .andReturn();
        Integer userId = JsonPath.read(signup.getResponse().getContentAsString(), "$.userId");

        verify(schoolAccountClient).link("STUDENT", 20, userId);
        verify(schoolAccountClient).link("TEACHER", 3, userId);
        verify(schoolAccountClient).link("GUARDIAN", 10, userId);

        // 2. Second signup attempt with same contact -> 409 ACCOUNT_EXISTS
        mockMvc.perform(post("/auth/signup")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                { "email": "suresh.reddy@modelschool.edu", "password": "AnotherPassword@2" }
                                """))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("ACCOUNT_EXISTS"));

        // 3. Single login with same password returns all 3 roles
        mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                { "identifier": "9845001003", "password": "SureshPassword@1" }
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.roles", contains("GUARDIAN", "STUDENT", "TEACHER")));
    }

    @Test
    void selfServiceLinkRolesLaterWithEmptyBodyAddsNewRole() throws Exception {
        // Year 1: Suresh is only a TEACHER
        when(schoolAccountClient.verifyAll("suresh.reddy@modelschool.edu", null))
                .thenReturn(List.of(
                        new MatchedProfile("TEACHER", 3, "suresh.reddy@modelschool.edu", "9845001003", null)
                ));

        MvcResult signup = mockMvc.perform(post("/auth/signup")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                { "email": "suresh.reddy@modelschool.edu", "password": "SureshPassword@1" }
                                """))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.roles", contains("TEACHER")))
                .andReturn();
        Integer userId = JsonPath.read(signup.getResponse().getContentAsString(), "$.userId");
        String accessToken = JsonPath.read(signup.getResponse().getContentAsString(), "$.accessToken");

        // Unauthenticated -> 401
        mockMvc.perform(post("/auth/roles/link"))
                .andExpect(status().isUnauthorized());

        // Year 2: GUARDIAN profile is added with same email & phone
        when(schoolAccountClient.verifyAll("suresh.reddy@modelschool.edu", "9845001003"))
                .thenReturn(List.of(
                        new MatchedProfile("TEACHER", 3, "suresh.reddy@modelschool.edu", "9845001003", userId),
                        new MatchedProfile("GUARDIAN", 10, "suresh.reddy@modelschool.edu", "9845001003", null)
                ));

        // Empty body uses stored email & phoneNumber and links GUARDIAN to the same account
        mockMvc.perform(post("/auth/roles/link")
                        .header("Authorization", "Bearer " + accessToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.roles", contains("GUARDIAN", "TEACHER")))
                .andExpect(jsonPath("$.accessToken").isNotEmpty());

        verify(schoolAccountClient).link("GUARDIAN", 10, userId);

        // Login with same original password now includes both roles
        mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                { "identifier": "suresh.reddy@modelschool.edu", "password": "SureshPassword@1" }
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.roles", contains("GUARDIAN", "TEACHER")));
    }

    @Test
    void signupRollsBackUserAndUnlinksPreviouslyLinkedProfilesIfSecondLinkFails() throws Exception {
        when(schoolAccountClient.verifyAll(any(), any()))
                .thenReturn(List.of(
                        new MatchedProfile("TEACHER", 3, "rollback@modelschool.edu", "9999988888", null),
                        new MatchedProfile("GUARDIAN", 77, "rollback@modelschool.edu", "9999988888", null)
                ));
        doThrow(ApiException.conflict("ALREADY_REGISTERED", "already linked"))
                .when(schoolAccountClient).link(eq("GUARDIAN"), eq(77), anyInt());

        mockMvc.perform(post("/auth/signup")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                { "email": "rollback@modelschool.edu", "password": "StrongPassword@1" }
                                """))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("ALREADY_REGISTERED"));

        // TEACHER #3 was unlinked during compensating rollback
        verify(schoolAccountClient).unlink(eq("TEACHER"), eq(3), anyInt());

        // Compensating rollback deleted the app_user, so login fails with 401
        mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                { "identifier": "rollback@modelschool.edu", "password": "StrongPassword@1" }
                                """))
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
    void apiRouteRequiresValidJwtAtGateway() throws Exception {
        mockMvc.perform(get("/api/v1/enrolments"))
                .andExpect(status().isUnauthorized());
    }
}
