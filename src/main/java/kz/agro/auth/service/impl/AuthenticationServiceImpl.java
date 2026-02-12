package kz.agro.auth.service.impl;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import kz.agro.auth.request.LoginRequest;
import kz.agro.auth.request.OtpVerificationRequest;
import kz.agro.auth.response.AuthenticationResponse;
import kz.agro.auth.service.AuthenticationService;
import kz.agro.auth.service.KeycloakAdminRestService;
import kz.agro.auth.service.OtpService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpHeaders;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.UUID;

@Service
@RequiredArgsConstructor
public class AuthenticationServiceImpl implements AuthenticationService {
        private final JdbcTemplate jdbcTemplate;
        private final OtpService otpService;
        private final KeycloakAdminRestService keycloakAdminRestService;

        @Override
        public void sendOtp(LoginRequest request) {
                String identifier = "email".equalsIgnoreCase(request.getLoginType())
                                ? request.getEmail()
                                : request.getPhone();
                otpService.generateOtp(identifier);
        }

        @Override
        public AuthenticationResponse verifyOtp(OtpVerificationRequest request) {
                String identifier = "email".equalsIgnoreCase(request.getLoginType())
                                ? request.getEmail()
                                : request.getPhone();

                boolean isValid = otpService.validateOtp(identifier, request.getCode());
                if (!isValid) {
                        throw new RuntimeException("Invalid OTP");
                }

                otpService.deleteOtp(identifier);

                String keycloakId;
                String keycloakUsername;

                if ("email".equalsIgnoreCase(request.getLoginType())) {
                        String email = request.getEmail();
                        List<Map<String, Object>> users = jdbcTemplate.queryForList(
                                "SELECT user_id, email as username FROM public.customer_profiles WHERE email = ?", email);
                        
                        if (users.isEmpty()) {
                                Map<String, String> newUser = registerNewUser(null, email);
                                keycloakId = newUser.get("keycloakId");
                                keycloakUsername = newUser.get("keycloakUsername");
                        } else {
                                keycloakId = (String) users.get(0).get("user_id");
                                keycloakUsername = (String) users.get(0).get("username");
                        }
                } else {
                        String phone = request.getPhone();
                        List<Map<String, Object>> users = jdbcTemplate.queryForList(
                                "SELECT user_id, phone as username FROM public.customer_profiles WHERE phone = ?", phone);

                        if (users.isEmpty()) {
                                Map<String, String> newUser = registerNewUser(phone, null);
                                keycloakId = newUser.get("keycloakId");
                                keycloakUsername = newUser.get("keycloakUsername");
                        } else {
                                keycloakId = (String) users.get(0).get("user_id");
                                keycloakUsername = (String) users.get(0).get("username");
                        }
                }

                String dynamicPassword = UUID.randomUUID().toString();

                keycloakAdminRestService.setUserPassword(keycloakId, dynamicPassword);

                Map<String, Object> tokenResponse = keycloakAdminRestService.getUserToken(
                                keycloakUsername, dynamicPassword);

                String jwtToken = (String) tokenResponse.get("access_token");
                String refreshToken = (String) tokenResponse.get("refresh_token");

                keycloakAdminRestService.clearUserPassword(keycloakId);

                return AuthenticationResponse.builder()
                                .accessToken(jwtToken)
                                .refreshToken(refreshToken)
                                .build();
        }

        @Transactional
        protected Map<String, String> registerNewUser(String phone, String email) {
                String keycloakUsername = phone != null ? phone : email;
                String initialPassword = UUID.randomUUID().toString();

                String keycloakId = keycloakAdminRestService.createUser(
                                keycloakUsername,
                                phone,
                                email,
                                List.of("CUSTOMER"),
                                initialPassword);

                jdbcTemplate.update(
                        "INSERT INTO public.customer_profiles (user_id, phone, email, created_at, is_active) VALUES (?, ?, ?, NOW(), true)",
                        keycloakId, phone, email
                );

                return Map.of(
                        "keycloakId", keycloakId,
                        "keycloakUsername", keycloakUsername
                );
        }

        @Override
        public void refreshToken(
                        HttpServletRequest request,
                        HttpServletResponse response) throws IOException {
                final String authHeader = request.getHeader(HttpHeaders.AUTHORIZATION);
                if (authHeader == null || !authHeader.startsWith("Bearer ")) {
                        return;
                }
                final String refreshToken = authHeader.substring(7);

                try {
                        Map<String, Object> tokenResponse = keycloakAdminRestService.refreshUserToken(refreshToken);

                        String accessToken = (String) tokenResponse.get("access_token");
                        String newRefreshToken = (String) tokenResponse.get("refresh_token");

                        var authResponse = AuthenticationResponse.builder()
                                        .accessToken(accessToken)
                                        .refreshToken(newRefreshToken)
                                        .build();
                        new ObjectMapper().writeValue(response.getOutputStream(), authResponse);
                } catch (Exception e) {
                        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
                        new ObjectMapper().writeValue(response.getOutputStream(),
                                        Map.of("error", "Invalid or expired refresh token"));
                }
        }
}
