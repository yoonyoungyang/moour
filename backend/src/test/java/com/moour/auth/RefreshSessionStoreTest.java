package com.moour.auth;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.TestPropertySource;

@SpringBootTest
@TestPropertySource(properties = "spring.datasource.url=jdbc:h2:mem:refresh-test;DB_CLOSE_DELAY=-1")
class RefreshSessionStoreTest {
    @Autowired MemberRepository members;
    @Autowired RefreshSessionStore sessions;
    @Autowired JdbcTemplate jdbc;

    @Test
    void revokingOneLoginDoesNotRevokeAnother() {
        long member = members.findOrCreate(779911L);
        String first = sessions.issue(member);
        String second = sessions.issue(member);

        sessions.revoke(first);

        assertThat(sessions.findMember(first)).isEmpty();
        assertThat(sessions.findMember(second)).contains(member);
    }

    @Test
    void expiredRefreshTokenCannotBeUsed() {
        long member = members.findOrCreate(779912L);
        String token = sessions.issue(member);
        jdbc.update("UPDATE refresh_sessions SET expires_at = ? WHERE member_id = ?",
            java.sql.Timestamp.from(java.time.Instant.now().minusSeconds(60)), member);
        assertThat(sessions.findMember(token)).isEmpty();
    }
}
