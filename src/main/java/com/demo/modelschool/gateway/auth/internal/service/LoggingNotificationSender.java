package com.demo.modelschool.gateway.auth.internal.service;

import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

@Slf4j
@Component
public class LoggingNotificationSender implements NotificationSender {

    @Override
    public void sendPasswordResetToken(String destination, String rawResetToken) {
        // Dev/demo implementation; replace with SMTP/SMS provider in production.
        log.info("Password reset token dispatched to {}: {}", destination, rawResetToken);
    }
}
