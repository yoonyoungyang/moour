package com.moour.auth;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import com.nimbusds.jose.jwk.source.ImmutableSecret;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.HttpStatusEntryPoint;

@Configuration
public class SecurityConfig {
    @Bean
    JwtDecoder jwtDecoder(@Value("${MOOUR_JWT_SECRET}") String secret) {
        byte[] bytes = secret.getBytes(StandardCharsets.UTF_8);
        if (bytes.length < 32) throw new IllegalArgumentException("JWT secret must be at least 32 bytes");
        var decoder = NimbusJwtDecoder.withSecretKey(new SecretKeySpec(bytes, "HmacSHA256"))
            .macAlgorithm(MacAlgorithm.HS256).build();
        decoder.setJwtValidator(JwtValidators.createDefaultWithIssuer("moour"));
        return decoder;
    }

    @Bean
    JwtEncoder jwtEncoder(@Value("${MOOUR_JWT_SECRET}") String secret) {
        return new NimbusJwtEncoder(new ImmutableSecret<>(
            new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256")));
    }

    @Bean
    @Order(1)
    SecurityFilterChain apiSecurity(HttpSecurity http) throws Exception {
        return http.securityMatcher("/api/**")
            .authorizeHttpRequests(auth -> auth.requestMatchers("/api/csrf", "/api/auth/refresh", "/api/auth/logout").permitAll()
                .anyRequest().authenticated())
            .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .exceptionHandling(ex -> ex.authenticationEntryPoint(new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED)))
            .oauth2ResourceServer(oauth -> oauth.jwt(Customizer.withDefaults()))
            .logout(logout -> logout.logoutUrl("/api/logout")
                .logoutSuccessHandler((request, response, authentication) ->
                    response.setStatus(HttpStatus.NO_CONTENT.value())))
            .build();
    }

    @Bean
    @Order(2)
    SecurityFilterChain loginSecurity(HttpSecurity http, MemberRepository members, RefreshSessionStore sessions,
            @Value("${moour.frontend-url}") String frontendUrl,
            @Value("${MOOUR_COOKIE_SECURE:false}") boolean secureCookie,
            @Value("${MOOUR_REFRESH_DAYS:7}") long refreshDays) throws Exception {
        return http.authorizeHttpRequests(auth -> auth
                .requestMatchers("/oauth2/**", "/login/**").permitAll()
                .anyRequest().authenticated())
            .oauth2Login(oauth -> oauth
                .successHandler((request, response, authentication) -> {
                    try {
                        OAuth2User user = (OAuth2User) authentication.getPrincipal();
                        Number kakaoId = user.getAttribute("id");
                        if (kakaoId == null) throw new IllegalStateException("Missing Kakao ID");
                        long memberId = members.findOrCreate(kakaoId.longValue());
                        String refreshToken = sessions.issue(memberId);
                        ResponseCookie cookie = ResponseCookie.from("MOOUR_REFRESH", refreshToken)
                            .httpOnly(true).secure(secureCookie).sameSite("Lax").path("/api/auth")
                            .maxAge(Duration.ofDays(refreshDays)).build();
                        response.addHeader(HttpHeaders.SET_COOKIE, cookie.toString());
                        response.sendRedirect(frontendUrl + "/");
                    } catch (RuntimeException ex) {
                        var session = request.getSession(false);
                        if (session != null) session.invalidate();
                        org.springframework.security.core.context.SecurityContextHolder.clearContext();
                        response.sendRedirect(frontendUrl + "/?login=failed");
                    }
                })
                .failureHandler((request, response, exception) ->
                    response.sendRedirect(frontendUrl + "/?login=failed")))
            .build();
    }
}
