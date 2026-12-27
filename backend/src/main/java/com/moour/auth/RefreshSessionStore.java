package com.moour.auth;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Optional;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class RefreshSessionStore {
    private final JdbcTemplate jdbc;
    private final SecureRandom random = new SecureRandom();
    private final Duration lifetime;

    public RefreshSessionStore(JdbcTemplate jdbc, @Value("${MOOUR_REFRESH_DAYS:7}") long days) {
        if (days < 1) throw new IllegalArgumentException("Refresh lifetime must be positive");
        this.jdbc = jdbc;
        this.lifetime = Duration.ofDays(days);
    }

    public String issue(long memberId) {
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        jdbc.update("INSERT INTO refresh_sessions (member_id, token_hash, expires_at) VALUES (?, ?, ?)",
            memberId, hash(token), Timestamp.from(Instant.now().plus(lifetime)));
        return token;
    }

    public Optional<Long> findMember(String token) {
        if (!validFormat(token)) return Optional.empty();
        return jdbc.query("SELECT member_id FROM refresh_sessions WHERE token_hash = ? AND expires_at > ?",
            (rs, rowNum) -> rs.getLong("member_id"), hash(token), Timestamp.from(Instant.now()))
            .stream().findFirst();
    }

    public void revoke(String token) {
        if (validFormat(token)) {
            jdbc.update("DELETE FROM refresh_sessions WHERE token_hash = ?", hash(token));
        }
    }

    private boolean validFormat(String token) {
        return token != null && token.matches("[A-Za-z0-9_-]{43}");
    }

    private String hash(String token) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                .digest(token.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException(ex);
        }
    }
}
