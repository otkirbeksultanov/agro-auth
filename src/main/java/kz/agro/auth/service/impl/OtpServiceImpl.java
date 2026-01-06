package kz.agro.auth.service.impl;

import kz.agro.auth.entity.Otp;
import kz.agro.auth.repository.OtpRepository;
import kz.agro.auth.service.OtpService;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.Random;

@Service
@RequiredArgsConstructor
public class OtpServiceImpl implements OtpService {

    private final OtpRepository otpRepository;

    @Override
    public String generateOtp(String phone) {
        String code = String.valueOf(new Random().nextInt(900000) + 100000);
        saveOtp(phone, code);
        return code;
    }

    @Override
    public void saveOtp(String phone, String code) {
        Otp otp = Otp.builder()
                .phone(phone)
                .code(code)
                .expirationTime(LocalDateTime.now().plusMinutes(5))
                .build();
        otpRepository.save(otp);
    }

    @Override
    public boolean validateOtp(String phone, String code) {
        return otpRepository.findById(phone)
                .map(otp -> otp.getCode().equals(code) && otp.getExpirationTime().isAfter(LocalDateTime.now()))
                .orElse(false);
    }

    @Override
    public void deleteOtp(String phone) {
        otpRepository.deleteById(phone);
    }

    @Override
    public void deleteExpiredOtps() {
        otpRepository.deleteExpiredOtps(LocalDateTime.now());
    }
}
