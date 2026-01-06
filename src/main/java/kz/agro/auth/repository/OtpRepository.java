package kz.agro.auth.repository;

import kz.agro.auth.entity.Otp;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;

public interface OtpRepository extends JpaRepository<Otp, String> {

    @Modifying
    @Transactional
    @Query("DELETE FROM Otp o WHERE o.expirationTime < :now")
    void deleteExpiredOtps(LocalDateTime now);
}
