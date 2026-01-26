package kz.agro.auth.service;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import kz.agro.auth.request.LoginRequest;
import kz.agro.auth.request.OtpVerificationRequest;
import kz.agro.auth.response.AuthenticationResponse;

import java.io.IOException;

public interface AuthenticationService {
    void sendOtp(LoginRequest request);

    AuthenticationResponse verifyOtp(OtpVerificationRequest request);

    void refreshToken(HttpServletRequest request, HttpServletResponse response) throws IOException;
}
