package kz.agro.auth.service;

import kz.agro.auth.entity.Otp;

public interface OtpService {
    String generateOtp(String phone);

    boolean validateOtp(String phone, String code);

    void saveOtp(String phone, String code);

    void deleteOtp(String phone);

    void deleteExpiredOtps();
}
