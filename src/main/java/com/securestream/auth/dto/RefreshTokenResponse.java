package com.securestream.auth.dto;

public class RefreshTokenResponse {

    private String accessToken;
    private String refreshToken;
    private String tokenType;

    public RefreshTokenResponse() {
    }

    public RefreshTokenResponse(
            String accessToken,
            String refreshToken,
            String tokenType
    ) {
        this.accessToken = accessToken;
        this.refreshToken = refreshToken;
        this.tokenType = tokenType;
    }

    public String getAccessToken() {
        return accessToken;
    }

    public void setAccessToken(String accessToken) {
        this.accessToken = accessToken;
    }

    public String getRefreshToken() {
        return refreshToken;
    }

    public void setRefreshToken(String refreshToken) {
        this.refreshToken = refreshToken;
    }

    public String getTokenType() {
        return tokenType;
    }

    public void setTokenType(String tokenType) {
        this.tokenType = tokenType;
    }

    public static RefreshTokenResponseBuilder builder() {
        return new RefreshTokenResponseBuilder();
    }

    public static class RefreshTokenResponseBuilder {

        private String accessToken;
        private String refreshToken;
        private String tokenType;

        public RefreshTokenResponseBuilder accessToken(
                String accessToken
        ) {
            this.accessToken = accessToken;
            return this;
        }

        public RefreshTokenResponseBuilder refreshToken(
                String refreshToken
        ) {
            this.refreshToken = refreshToken;
            return this;
        }

        public RefreshTokenResponseBuilder tokenType(
                String tokenType
        ) {
            this.tokenType = tokenType;
            return this;
        }

        public RefreshTokenResponse build() {

            return new RefreshTokenResponse(
                    accessToken,
                    refreshToken,
                    tokenType
            );
        }
    }
}