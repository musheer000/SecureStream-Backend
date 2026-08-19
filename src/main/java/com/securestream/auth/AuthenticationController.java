package com.securestream.auth;

import com.securestream.auth.dto.AuthResponse;
import com.securestream.auth.dto.LoginRequest;
import com.securestream.auth.dto.RefreshTokenRequest;
import com.securestream.auth.dto.RefreshTokenResponse;
import com.securestream.auth.dto.RegisterRequest;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import java.util.concurrent.TimeUnit;

@RestController
@RequestMapping("/api/v1/auth")
public class AuthenticationController {

    private final AuthenticationService authenticationService;
    private final StringRedisTemplate redisTemplate;

    public AuthenticationController(AuthenticationService authenticationService, StringRedisTemplate redisTemplate) {
        this.authenticationService = authenticationService;
        this.redisTemplate = redisTemplate;
    }

    private String getClientIP(HttpServletRequest request) {
        String xfHeader = request.getHeader("X-Forwarded-For");
        if (xfHeader == null) {
            return request.getRemoteAddr();
        }
        return xfHeader.split(",")[0];
    }

    private boolean isRateLimited(String ip) {
        try {
            String key = "rate_limit:login:" + ip;
            Long attempts = redisTemplate.opsForValue().increment(key);
            if (attempts != null && attempts == 1) {
                redisTemplate.expire(key, 1, TimeUnit.MINUTES);
            }
            return attempts != null && attempts > 10;
        } catch (Exception e) {
            // Redis unavailable — fail open (allow login) to avoid blocking all users
            return false;
        }
    }

    @PostMapping("/register")
    public ResponseEntity<AuthResponse> register(@Valid @RequestBody RegisterRequest request) {
        return ResponseEntity.status(HttpStatus.CREATED).body(authenticationService.register(request));
    }

    @PostMapping("/login")
    public ResponseEntity<?> login(@Valid @RequestBody LoginRequest request, HttpServletRequest httpRequest) {
        String ip = getClientIP(httpRequest);
        if (isRateLimited(ip)) {
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS).body("IP blocked due to too many failed login attempts");
        }
        try {
            return ResponseEntity.ok(authenticationService.login(request));
        } catch (IllegalArgumentException ex) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(ex.getMessage());
        }
    }

    @PostMapping("/refresh-token")
    public ResponseEntity<RefreshTokenResponse> refreshToken(@Valid @RequestBody RefreshTokenRequest request) {
        return ResponseEntity.ok(authenticationService.refreshToken(request));
    }
    
    @PostMapping("/logout")
    public ResponseEntity<?> logout(@RequestBody RefreshTokenRequest request) {
        authenticationService.revokeToken(request);
        return ResponseEntity.ok("Logged out successfully");
    }
}
