package com.moour.auth;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.mock.web.MockHttpSession;

@SpringBootTest
@AutoConfigureMockMvc
@TestPropertySource(properties = "spring.datasource.url=jdbc:h2:mem:refresh-api-test;DB_CLOSE_DELAY=-1")
class RefreshApiIntegrationTest {
    @Autowired MockMvc mvc;
    @Autowired MemberRepository members;
    @Autowired RefreshSessionStore sessions;
    @Autowired ObjectMapper objectMapper;

    @Test
    void logoutRevokesOnlyCurrentRefreshWhileAccessTokenRemainsValid() throws Exception {
        long member = members.findOrCreate(556677L);
        String first = sessions.issue(member);
        String second = sessions.issue(member);
        Cookie firstCookie = new Cookie("MOOUR_REFRESH", first);
        Cookie secondCookie = new Cookie("MOOUR_REFRESH", second);

        var refresh = mvc.perform(post("/api/auth/refresh").cookie(firstCookie).with(csrf()))
            .andExpect(status().isOk()).andReturn();
        String access = objectMapper.readTree(refresh.getResponse().getContentAsString())
            .get("accessToken").asText();

        mvc.perform(post("/api/auth/logout").cookie(firstCookie).with(csrf()))
            .andExpect(status().isNoContent());
        mvc.perform(post("/api/auth/refresh").cookie(firstCookie).with(csrf()))
            .andExpect(status().isUnauthorized());
        mvc.perform(post("/api/auth/refresh").cookie(secondCookie).with(csrf()))
            .andExpect(status().isOk());
        mvc.perform(get("/api/me").header("Authorization", "Bearer " + access))
            .andExpect(status().isOk());
    }

    @Test
    void csrfEndpointTokenWorksForBrowserRefresh() throws Exception {
        long member = members.findOrCreate(556678L);
        String refreshToken = sessions.issue(member);
        var response = mvc.perform(get("/api/csrf")).andExpect(status().isOk()).andReturn();
        var csrf = objectMapper.readTree(response.getResponse().getContentAsString());
        var session = (MockHttpSession) response.getRequest().getSession(false);
        mvc.perform(post("/api/auth/refresh").session(session)
                .cookie(new Cookie("MOOUR_REFRESH", refreshToken))
                .header(csrf.get("headerName").asText(), csrf.get("token").asText()))
            .andExpect(status().isOk());
    }

    @Test
    void refreshRequiresCsrfToken() throws Exception {
        mvc.perform(post("/api/auth/refresh")).andExpect(status().isForbidden());
    }
}
