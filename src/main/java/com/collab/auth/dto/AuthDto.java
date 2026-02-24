package com.collab.auth.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.Data;
import lombok.AllArgsConstructor;

public class AuthDto {

    @Data @AllArgsConstructor
    public static class UserInfo {
        private Long id;
        private String email;
        private String displayName;
    }

    @Data
    public static class RegisterRequest {
        @Email @NotBlank
        private String email;

        @NotBlank @Size(min = 8, max = 100)
        private String password;

        @NotBlank @Size(min = 2, max = 100)
        private String displayName;
    }

    @Data
    public static class LoginRequest {
        @Email @NotBlank
        private String email;

        @NotBlank
        private String password;

        private String deviceInfo;
    }

    @Data
    public static class RefreshRequest {
        @NotBlank
        private String refreshToken;
    }

    @Data
    public static class AuthResponse {
        private String accessToken;
        private String refreshToken;
        private Long userId;
        private String email;
        private String displayName;

        public static AuthResponse of(String accessToken, String refreshToken,
                                      Long userId, String email, String displayName) {
            AuthResponse r = new AuthResponse();
            r.accessToken = accessToken;
            r.refreshToken = refreshToken;
            r.userId = userId;
            r.email = email;
            r.displayName = displayName;
            return r;
        }
    }
}
