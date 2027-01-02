package com.demo.modelschool.gateway.auth.internal.config;

import com.demo.modelschool.gateway.auth.internal.entity.AppUser;
import com.demo.modelschool.gateway.auth.internal.repository.AppUserRepository;
import com.demo.modelschool.gateway.auth.internal.util.ContactNormalizer;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

@Slf4j
@Component
@RequiredArgsConstructor
public class AdminBootstrapRunner implements ApplicationRunner {

    private final AppUserRepository appUserRepository;
    private final PasswordEncoder passwordEncoder;

    @Value("${auth.admin.email}")
    private String adminEmail;

    @Value("${auth.admin.phone-number}")
    private String adminPhone;

    @Value("${auth.admin.password}")
    private String adminPassword;

    @Override
    public void run(ApplicationArguments args) {
        String email = ContactNormalizer.normalizeEmail(adminEmail);
        String phone = ContactNormalizer.normalizePhone(adminPhone);
        if (appUserRepository.findByEmail(email).isPresent()) {
            return;
        }
        AppUser admin = new AppUser();
        admin.setEmail(email);
        admin.setPhoneNumber(phone);
        admin.setPasswordHash(passwordEncoder.encode(adminPassword));
        admin.addRole("ADMIN");
        admin.setEnabled(true);
        appUserRepository.save(admin);
        log.info("Bootstrapped default ADMIN account: {}", email);
    }
}
