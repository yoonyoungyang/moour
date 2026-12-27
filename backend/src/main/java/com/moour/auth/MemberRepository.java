package com.moour.auth;

import java.util.Optional;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class MemberRepository {
    private final JdbcTemplate jdbc;

    public MemberRepository(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public long findOrCreate(long kakaoId) {
        var existing = findId(kakaoId);
        if (existing.isPresent()) return existing.get();
        try {
            jdbc.update("INSERT INTO members (kakao_id) VALUES (?)", kakaoId);
        } catch (DuplicateKeyException ignored) {
            // Another login may have registered this account at the same time.
        }
        return findId(kakaoId).orElseThrow();
    }

    public Optional<Long> findId(long kakaoId) {
        return jdbc.query("SELECT id FROM members WHERE kakao_id = ?",
                (rs, rowNum) -> rs.getLong("id"), kakaoId).stream().findFirst();
    }
}
