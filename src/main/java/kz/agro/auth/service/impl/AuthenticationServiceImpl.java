package kz.agro.auth.service.impl;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import kz.agro.auth.config.JwtService;
import kz.agro.auth.entity.Role;
import kz.agro.auth.entity.Token;
import kz.agro.auth.entity.TokenType;
import kz.agro.auth.entity.User;
import kz.agro.auth.repository.TokenRepository;
import kz.agro.auth.repository.UserRepository;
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

@Service
@RequiredArgsConstructor
public class AuthenticationServiceImpl implements AuthenticationService {
    private final UserRepository repository;
    private final TokenRepository tokenRepository;
    private final JwtService jwtService;
    private final OtpService otpService;
    private final KeycloakAdminRestService keycloakAdminRestService;

    @Override
    public void sendOtp(PhoneRequest request) {
        otpService.generateOtp(request.getPhone());
        // In real world, send SMS here
    }

    @Override
    public AuthenticationResponse verifyOtp(OtpVerificationRequest request) {
        boolean isValid = otpService.validateOtp(request.getPhone(), request.getCode());
        if (!isValid) {
            throw new RuntimeException("Invalid OTP");
        }

        // Delete OTP after successful verification to prevent reuse
        otpService.deleteOtp(request.getPhone());

        User user = repository.findByPhone(request.getPhone())
                .orElseGet(() -> registerNewUser(request.getPhone()));

        var jwtToken = jwtService.generateToken(user);
        var refreshToken = jwtService.generateRefreshToken(user);
        revokeAllUserTokens(user);
        saveUserToken(user, jwtToken);
        return AuthenticationResponse.builder()
                .accessToken(jwtToken)
                .refreshToken(refreshToken)
                .build();
    }

    private User registerNewUser(String phone) {
        // 1) Create in Keycloak
        String keycloakId = keycloakAdminRestService.createUser(phone, List.of("CUSTOMER"));

        // 2) Save locally
        var user = User.builder()
                .phone(phone)
                .keycloakId(keycloakId)
                .role(Role.USER)
                .build();
        return repository.save(user);
    }

    private void saveUserToken(User user, String jwtToken) {
        var token = Token.builder()
                .user(user)
                .token(jwtToken)
                .tokenType(TokenType.BEARER)
                .expired(false)
                .revoked(false)
                .build();
        tokenRepository.save(token);
    }

    private void revokeAllUserTokens(User user) {
        var validUserTokens = tokenRepository.findAllValidTokenByUser(user.getId());
        if (validUserTokens.isEmpty())
            return;
        validUserTokens.forEach(token -> {
            token.setExpired(true);
            token.setRevoked(true);
        });
        tokenRepository.saveAll(validUserTokens);
    }

    @Override
    public void refreshToken(
            HttpServletRequest request,
            HttpServletResponse response) throws IOException {
        final String authHeader = request.getHeader(HttpHeaders.AUTHORIZATION);
        final String refreshToken;
        final String userPhone;
        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            return;
        }
        refreshToken = authHeader.substring(7);
        userPhone = jwtService.extractUsername(refreshToken); // Username is phone now
        if (userPhone != null) {
            var user = repository.findByPhone(userPhone)
                    .orElseThrow();
            if (jwtService.isTokenValid(refreshToken, user)) {
                var accessToken = jwtService.generateToken(user);
                revokeAllUserTokens(user);
                saveUserToken(user, accessToken);
                var authResponse = AuthenticationResponse.builder()
                        .accessToken(accessToken)
                        .refreshToken(refreshToken)
                        .build();
                new ObjectMapper().writeValue(response.getOutputStream(), authResponse);
            }
        }
    }
}
