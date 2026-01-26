package kz.agro.auth.service.impl;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import kz.agro.auth.entity.Role;
import kz.agro.auth.entity.User;
import kz.agro.auth.repository.UserRepository;
import kz.agro.auth.request.GoogleLoginRequest;
import kz.agro.auth.request.OtpVerificationRequest;
import kz.agro.auth.request.PhoneRequest;
import kz.agro.auth.response.AuthenticationResponse;
import kz.agro.auth.service.AuthenticationService;
import kz.agro.auth.service.KeycloakAdminRestService;
import kz.agro.auth.service.OtpService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpHeaders;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.UUID;

@Service
@RequiredArgsConstructor
public class AuthenticationServiceImpl implements AuthenticationService {
    private final UserRepository repository;
    private final OtpService otpService;
    private final KeycloakAdminRestService keycloakAdminRestService;

    @Override
    public void sendOtp(PhoneRequest request) {
        otpService.generateOtp(request.getPhone());
    }

    @Override
    public AuthenticationResponse verifyOtp(OtpVerificationRequest request) {
        boolean isValid = otpService.validateOtp(request.getPhone(), request.getCode());
        if (!isValid) {
            throw new RuntimeException("Invalid OTP");
        }

        otpService.deleteOtp(request.getPhone());

        User user = repository.findByPhone(request.getPhone())
                .orElseGet(() -> registerNewUser(request.getPhone()));

        String dynamicPassword = UUID.randomUUID().toString();

        keycloakAdminRestService.setUserPassword(user.getKeycloakId(), dynamicPassword);

        Map<String, Object> tokenResponse = keycloakAdminRestService.getUserToken(
                user.getKeycloakUsername(), dynamicPassword);

        String jwtToken = (String) tokenResponse.get("access_token");
        String refreshToken = (String) tokenResponse.get("refresh_token");

        keycloakAdminRestService.clearUserPassword(user.getKeycloakId());

        return AuthenticationResponse.builder()
                .accessToken(jwtToken)
                .refreshToken(refreshToken)
                .build();
    }

    @Override
    public AuthenticationResponse googleLogin(GoogleLoginRequest request) {
        // Find or create user by email
        // Using email as the identifier in repository for social login
        User user = repository.findByPhone(request.getEmail())
                .orElseGet(() -> registerNewUser(request.getEmail()));

        String dynamicPassword = UUID.randomUUID().toString();

        keycloakAdminRestService.setUserPassword(user.getKeycloakId(), dynamicPassword);

        Map<String, Object> tokenResponse = keycloakAdminRestService.getUserToken(
                user.getKeycloakUsername(), dynamicPassword);

        String jwtToken = (String) tokenResponse.get("access_token");
        String refreshToken = (String) tokenResponse.get("refresh_token");

        keycloakAdminRestService.clearUserPassword(user.getKeycloakId());

        return AuthenticationResponse.builder()
                .accessToken(jwtToken)
                .refreshToken(refreshToken)
                .build();
    }

    private User registerNewUser(String phone) {
        String randomDigits = String.format("%05d", new Random().nextInt(100000));
        String keycloakUsername = "user_" + randomDigits + "_" + System.currentTimeMillis() % 10000;

        String initialPassword = UUID.randomUUID().toString();

        String keycloakId = keycloakAdminRestService.createUser(
                keycloakUsername,
                phone,
                List.of("CUSTOMER"),
                initialPassword);

        var user = User.builder()
                .phone(phone)
                .keycloakId(keycloakId)
                .keycloakUsername(keycloakUsername)
                .role(Role.USER)
                .build();
        return repository.save(user);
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
