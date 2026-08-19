package com.securestream.auth;

import com.securestream.security.JwtService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class RefreshTokenService {

    private static final String KEY_PREFIX = "securestream:refresh:";

    @Autowired(required = false)
    private StringRedisTemplate redisTemplate;

    private final JwtService jwtService;

    // In-memory fallback map if Redis is not running locally
    private final Map<String, String> inMemoryTokenMap = new ConcurrentHashMap<>();

    @Value("${jwt.refresh-expiration}")
    private long refreshExpiration;

    public RefreshTokenService(JwtService jwtService) {
        this.jwtService = jwtService;
    }

    public String createRefreshToken(UserDetails userDetails) {
        String refreshToken = jwtService.generateRefreshToken(userDetails);
        String key = buildKey(refreshToken);

        if (redisTemplate != null) {
            try {
                redisTemplate.opsForValue().set(
                        key,
                        userDetails.getUsername(),
                        Duration.ofMillis(refreshExpiration)
                );
                return refreshToken;
            } catch (Exception ignored) {
                // Fallback to in-memory store if Redis server connection fails
            }
        }
        
        inMemoryTokenMap.put(key, userDetails.getUsername());
        return refreshToken;
    }

    public boolean isStoredRefreshToken(String refreshToken, String username) {
        String key = buildKey(refreshToken);

        if (redisTemplate != null) {
            try {
                String storedUsername = redisTemplate.opsForValue().get(key);
                if (storedUsername != null) {
                    return username.equals(storedUsername);
                }
            } catch (Exception ignored) {
                // Fallback to in-memory check
            }
        }

        String memoryUsername = inMemoryTokenMap.get(key);
        return username.equals(memoryUsername);
    }

    public void revokeRefreshToken(String refreshToken) {
        String key = buildKey(refreshToken);

        if (redisTemplate != null) {
            try {
                redisTemplate.delete(key);
            } catch (Exception ignored) {
                // Fallback to in-memory revocation
            }
        }

        inMemoryTokenMap.remove(key);
    }

    private String buildKey(String refreshToken) {
        return KEY_PREFIX + sha256(refreshToken);
    }

    private String sha256(String value) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(value.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder();
            for (byte b : hash) {
                hex.append(String.format("%02x", b));
            }
            return hex.toString();
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 algorithm unavailable", exception);
        }
    }
}