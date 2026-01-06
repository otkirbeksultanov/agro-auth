package kz.agro.auth.config;

import kz.agro.auth.service.OtpService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

@Slf4j
@Component
@RequiredArgsConstructor
public class ScheduledTasks {

    private final OtpService otpService;

    /**
     * Scheduled task to clean up expired OTP codes every 5 minutes
     */
    @Scheduled(fixedRate = 300000) // 5 minutes in milliseconds
    public void cleanupExpiredOtps() {
        log.info("Starting cleanup of expired OTP codes");
        otpService.deleteExpiredOtps();
        log.info("Cleanup of expired OTP codes completed");
    }
}
