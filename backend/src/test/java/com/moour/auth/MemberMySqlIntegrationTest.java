package com.moour.auth;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.MySQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

@SpringBootTest
@Testcontainers
class MemberMySqlIntegrationTest {
    @Container
    static final MySQLContainer<?> mysql = new MySQLContainer<>("mysql:8.4");

    @DynamicPropertySource
    static void databaseProperties(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", mysql::getJdbcUrl);
        registry.add("spring.datasource.username", mysql::getUsername);
        registry.add("spring.datasource.password", mysql::getPassword);
    }

    @Autowired MemberRepository members;
    @Autowired RefreshSessionStore sessions;
    @Autowired org.springframework.jdbc.core.JdbcTemplate jdbc;

    @Test
    void currentRefreshSessionIsRevokedInMySql() {
        long member = members.findOrCreate(100002L);
        String first = sessions.issue(member);
        String second = sessions.issue(member);
        var stored = jdbc.queryForList(
            "SELECT token_hash FROM refresh_sessions WHERE member_id = ?", String.class, member);
        assertThat(stored).doesNotContain(first, second);
        sessions.revoke(first);
        assertThat(sessions.findMember(first)).isEmpty();
        assertThat(sessions.findMember(second)).contains(member);
    }

    @Test
    void sameKakaoAccountReturnsExistingMember() {
        long first = members.findOrCreate(100001L);
        long second = members.findOrCreate(100001L);
        assertThat(second).isEqualTo(first);
    }
}
