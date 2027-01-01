package com.demo.modelschool.gateway.auth.internal.service;

public interface NotificationSender {

    void sendPasswordResetToken(String destination, String rawResetToken);
}
