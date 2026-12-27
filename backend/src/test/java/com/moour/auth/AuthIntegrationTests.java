package com.moour.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
@TestPropertySource(properties = "spring.datasource.url=jdbc:h2:mem:auth-test;DB_CLOSE_DELAY=-1")
class AuthIntegrationTests {
    @Autowired MockMvc mvc;
    @Autowired MemberRepository members;

    @Test
    void sameKakaoAccountDoesNotCreateTwoMembers() {
        assertThat(members.findOrCreate(123456L)).isEqualTo(members.findOrCreate(123456L));
    }

    @Test
    void authenticatedJwtCanReadOwnProfile() throws Exception {
        long memberId = members.findOrCreate(221122L);
        mvc.perform(get("/api/me").with(jwt().jwt(token -> token.subject(Long.toString(memberId)))))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.id").value(memberId));
    }

    @Test
    void unauthenticatedUserCannotReadProfile() throws Exception {
        mvc.perform(get("/api/me")).andExpect(status().isUnauthorized());
    }

    @Test
    void logoutRequiresCsrfToken() throws Exception {
        mvc.perform(post("/api/logout")).andExpect(status().isForbidden());
        mvc.perform(post("/api/logout").with(csrf())).andExpect(status().isNoContent());
    }
}
