package com.moour.auth;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpStatus;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.HttpStatusEntryPoint;
import org.springframework.security.oauth2.core.user.OAuth2User;

@Configuration
public class SecurityConfig {
    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http, MemberRepository members,
            @Value("${moour.frontend-url}") String frontendUrl) throws Exception {
        return http
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/oauth2/**", "/login/**", "/api/csrf").permitAll()
                .anyRequest().authenticated())
            .exceptionHandling(ex -> ex.defaultAuthenticationEntryPointFor(
                new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED),
                request -> request.getRequestURI().startsWith("/api/")))
            .oauth2Login(oauth -> oauth
                .successHandler((request, response, authentication) -> {
                    try {
                        OAuth2User user = (OAuth2User) authentication.getPrincipal();
                        Number kakaoId = user.getAttribute("id");
                        if (kakaoId == null) throw new IllegalStateException("Missing Kakao ID");
                        members.findOrCreate(kakaoId.longValue());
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
            .logout(logout -> logout.logoutUrl("/api/logout")
                .logoutSuccessHandler((request, response, authentication) ->
                    response.setStatus(HttpStatus.NO_CONTENT.value())))
            .build();
    }
}
