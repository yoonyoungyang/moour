package com.moour.auth;

import java.util.Optional;
import org.springframework.stereotype.Repository;

@Repository
public class RefreshSessionStore {
    public String issue(long memberId) {
        throw new UnsupportedOperationException("Not implemented");
    }

    public Optional<Long> findMember(String token) {
        throw new UnsupportedOperationException("Not implemented");
    }

    public void revoke(String token) {
        throw new UnsupportedOperationException("Not implemented");
    }
}
