package com.collab.auth.service;

import com.collab.auth.dto.AuthDto;
import com.collab.auth.entity.RefreshToken;
import com.collab.auth.entity.User;
import com.collab.auth.repository.RefreshTokenRepository;
import com.collab.auth.repository.UserRepository;
import com.collab.auth.security.JwtUtil;
import lombok.RequiredArgsConstructor;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.LocalDateTime;
import java.util.Base64;

@Service
@RequiredArgsConstructor
public class AuthService {

    private final UserRepository userRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final JwtUtil jwtUtil;
    private final PasswordEncoder passwordEncoder;

    @Transactional
    public AuthDto.AuthResponse register(AuthDto.RegisterRequest req) {
        if (userRepository.existsByEmail(req.getEmail())) {
            throw new IllegalArgumentException("Email already registered");
        }
        User user = User.builder()
                .email(req.getEmail())
                .passwordHash(passwordEncoder.encode(req.getPassword()))
                .displayName(req.getDisplayName())
                .build();
        userRepository.save(user);
        return buildAuthResponse(user, null);
    }

    @Transactional
    public AuthDto.AuthResponse login(AuthDto.LoginRequest req) {
        User user = userRepository.findByEmail(req.getEmail())
                .orElseThrow(() -> new IllegalArgumentException("Invalid credentials"));

        if (!passwordEncoder.matches(req.getPassword(), user.getPasswordHash())) {
            throw new IllegalArgumentException("Invalid credentials");
        }
        if (!user.getIsActive()) {
            throw new IllegalArgumentException("Account is deactivated");
        }
        return buildAuthResponse(user, req.getDeviceInfo());
    }

    @Transactional
    public AuthDto.AuthResponse refresh(String rawRefreshToken) {
        String tokenHash = hashToken(rawRefreshToken);
        RefreshToken stored = refreshTokenRepository.findByTokenHash(tokenHash)
                .orElseThrow(() -> new IllegalArgumentException("Invalid refresh token"));

        if (stored.isExpired()) {
            refreshTokenRepository.delete(stored);
            throw new IllegalArgumentException("Refresh token expired");
        }
        // Rotate: delete old, issue new
        refreshTokenRepository.delete(stored);
        return buildAuthResponse(stored.getUser(), null);
    }

    @Transactional
    public void logout(String accessToken) {
        jwtUtil.blacklistToken(accessToken);
        Long userId = jwtUtil.getUserIdFromToken(accessToken);
        userRepository.findById(userId).ifPresent(refreshTokenRepository::deleteAllByUser);
    }

    @Transactional(readOnly = true)
    public java.util.List<AuthDto.UserInfo> getUsersBulk(java.util.List<Long> ids) {
        return userRepository.findAllById(ids).stream()
                .map(u -> new AuthDto.UserInfo(u.getId(), u.getEmail(), u.getDisplayName()))
                .toList();
    }

    // ── Helpers ──────────────────────────────────────────────────────────────

    private AuthDto.AuthResponse buildAuthResponse(User user, String deviceInfo) {
        String accessToken = jwtUtil.generateAccessToken(user.getId(), user.getEmail());
        String rawRefresh = jwtUtil.generateRefreshToken(user.getId());

        RefreshToken rt = RefreshToken.builder()
                .user(user)
                .tokenHash(hashToken(rawRefresh))
                .deviceInfo(deviceInfo)
                .expiresAt(LocalDateTime.now().plusDays(7))
                .build();
        refreshTokenRepository.save(rt);

        return AuthDto.AuthResponse.of(accessToken, rawRefresh,
                user.getId(), user.getEmail(), user.getDisplayName());
    }

    private String hashToken(String token) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(token.getBytes(StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("SHA-256 not available", e);
        }
    }
}
