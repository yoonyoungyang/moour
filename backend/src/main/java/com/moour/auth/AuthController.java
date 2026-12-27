package com.moour.auth;

import java.time.Instant;
import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
public class AuthController {
    private final RefreshSessionStore sessions;
    private final JwtEncoder encoder;
    private final boolean secureCookie;
    private final long accessMinutes;

    public AuthController(RefreshSessionStore sessions, JwtEncoder encoder,
            @Value("${MOOUR_COOKIE_SECURE:false}") boolean secureCookie,
            @Value("${MOOUR_ACCESS_MINUTES:15}") long accessMinutes) {
        if (accessMinutes < 1) throw new IllegalArgumentException("Access lifetime must be positive");
        this.sessions = sessions;
        this.encoder = encoder;
        this.secureCookie = secureCookie;
        this.accessMinutes = accessMinutes;
    }

    @GetMapping("/api/csrf")
    Map<String, String> csrf(CsrfToken token) {
        return Map.of("token", token.getToken(), "headerName", token.getHeaderName());
    }

    @PostMapping("/api/auth/refresh")
    Map<String, String> refresh(@CookieValue(name = "MOOUR_REFRESH", required = false) String refresh) {
        long member = sessions.findMember(refresh)
            .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED));
        Instant now = Instant.now();
        var claims = JwtClaimsSet.builder().issuer("moour").subject(Long.toString(member))
            .issuedAt(now).expiresAt(now.plusSeconds(accessMinutes * 60)).build();
        String accessToken = encoder.encode(JwtEncoderParameters.from(
            JwsHeader.with(MacAlgorithm.HS256).build(), claims)).getTokenValue();
        return Map.of("accessToken", accessToken);
    }

    @PostMapping("/api/auth/logout")
    ResponseEntity<Void> logout(@CookieValue(name = "MOOUR_REFRESH", required = false) String refresh) {
        sessions.revoke(refresh);
        var expired = ResponseCookie.from("MOOUR_REFRESH", "")
            .httpOnly(true).secure(secureCookie).sameSite("Lax").path("/api/auth").maxAge(0).build();
        return ResponseEntity.noContent().header(HttpHeaders.SET_COOKIE, expired.toString()).build();
    }

    @GetMapping("/api/me")
    Map<String, Long> me(@AuthenticationPrincipal Jwt jwt) {
        if (jwt == null) throw new ResponseStatusException(HttpStatus.UNAUTHORIZED);
        try {
            return Map.of("id", Long.parseLong(jwt.getSubject()));
        } catch (NumberFormatException ex) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED);
        }
    }
}
