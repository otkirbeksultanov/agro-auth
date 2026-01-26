package kz.agro.auth.service;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import kz.agro.auth.request.GoogleLoginRequest;
import kz.agro.auth.request.OtpVerificationRequest;
import kz.agro.auth.request.PhoneRequest;
import kz.agro.auth.response.AuthenticationResponse;

import java.io.IOException;

public interface AuthenticationService {
    void sendOtp(PhoneRequest request);

    AuthenticationResponse verifyOtp(OtpVerificationRequest request);

    AuthenticationResponse googleLogin(GoogleLoginRequest request);

    void refreshToken(HttpServletRequest request, HttpServletResponse response) throws IOException;
}
