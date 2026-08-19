package com.securestream.auth;

import com.securestream.auth.dto.AuthResponse;
import com.securestream.auth.dto.LoginRequest;
import com.securestream.auth.dto.RefreshTokenRequest;
import com.securestream.auth.dto.RefreshTokenResponse;
import com.securestream.auth.dto.RegisterRequest;
import com.securestream.security.CustomUserDetailsService;
import com.securestream.security.JwtService;
import com.securestream.user.Role;
import com.securestream.user.User;
import com.securestream.user.UserRepository;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.time.Instant;

@Service
public class AuthenticationService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final AuthenticationManager authenticationManager;
    private final CustomUserDetailsService customUserDetailsService;
    private final RefreshTokenService refreshTokenService;
    private final com.securestream.behavior.UserBehaviorService userBehaviorService;
    private final com.securestream.threat.AuditLogService auditLogService;

    public AuthenticationService(
            UserRepository userRepository,
            PasswordEncoder passwordEncoder,
            JwtService jwtService,
            AuthenticationManager authenticationManager,
            CustomUserDetailsService customUserDetailsService,
            RefreshTokenService refreshTokenService,
            com.securestream.behavior.UserBehaviorService userBehaviorService,
            com.securestream.threat.AuditLogService auditLogService
    ) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.authenticationManager = authenticationManager;
        this.customUserDetailsService = customUserDetailsService;
        this.refreshTokenService = refreshTokenService;
        this.userBehaviorService = userBehaviorService;
        this.auditLogService = auditLogService;
    }

    public AuthResponse register(RegisterRequest request) {
        if (userRepository.existsByUsername(request.getUsername())) {
            throw new IllegalArgumentException("Username already taken");
        }
        if (userRepository.existsByEmail(request.getEmail())) {
            throw new IllegalArgumentException("Email already in use");
        }
        if (request.getRole() == Role.ADMIN) {
            throw new IllegalArgumentException("Admin registration is not allowed");
        }

        User user = User.builder()
                .username(request.getUsername())
                .email(request.getEmail())
                .passwordHash(passwordEncoder.encode(request.getPassword()))
                .role(request.getRole() != null ? request.getRole() : Role.VIEWER)
                .active(true)
                .build();
        userRepository.save(user);

        UserDetails userDetails = customUserDetailsService.loadUserByUsername(user.getUsername());
        String accessToken = jwtService.generateAccessToken(userDetails);
        String refreshToken = refreshTokenService.createRefreshToken(userDetails);

        return AuthResponse.builder()
                .accessToken(accessToken)
                .refreshToken(refreshToken)
                .tokenType("Bearer")
                .username(user.getUsername())
                .email(user.getEmail())
                .role(user.getRole().name())
                .build();
    }

    public AuthResponse login(LoginRequest request) {
        try {
            authenticationManager.authenticate(new UsernamePasswordAuthenticationToken(request.getUsername(), request.getPassword()));
        } catch (org.springframework.security.authentication.BadCredentialsException ex) {
            handleFailedLogin(request.getUsername());
            // Record failed login attempt for behavior analytics
            userBehaviorService.recordLogin(request.getUsername(), 1L, "127.0.0.1", false);
            throw new IllegalArgumentException("Invalid credentials");
        } catch (org.springframework.security.authentication.LockedException ex) {
            throw new IllegalArgumentException("Account is locked. Please try again later.");
        }

        User user = userRepository.findByUsername(request.getUsername()).orElseThrow(() -> new IllegalArgumentException("Invalid credentials"));
        user.setLastLogin(Instant.now());
        user.setFailedLoginAttempts(0);
        userRepository.save(user);

        // Record successful login for behavior analytics
        Long orgId = (user.getOrganization() != null) ? user.getOrganization().getId() : 1L;
        userBehaviorService.recordLogin(user.getUsername(), orgId, "127.0.0.1", true);

        // Audit trail
        auditLogService.log(orgId, user.getUsername(), "USER_LOGIN", "User", user.getId(),
                "Successful login by " + user.getUsername() + " [" + user.getRole().name() + "]");

        UserDetails userDetails = customUserDetailsService.loadUserByUsername(user.getUsername());
        String accessToken = jwtService.generateAccessToken(userDetails);
        String refreshToken = refreshTokenService.createRefreshToken(userDetails);

        return AuthResponse.builder()
                .accessToken(accessToken)
                .refreshToken(refreshToken)
                .tokenType("Bearer")
                .username(user.getUsername())
                .email(user.getEmail())
                .role(user.getRole().name())
                .build();
    }

    public RefreshTokenResponse refreshToken(RefreshTokenRequest request) {
        String refreshToken = request.getRefreshToken();
        try {
            if (!jwtService.isRefreshToken(refreshToken)) throw new IllegalArgumentException("Invalid token");
            String username = jwtService.extractUsername(refreshToken);
            UserDetails userDetails = customUserDetailsService.loadUserByUsername(username);
            if (!jwtService.isTokenValid(refreshToken, userDetails)) throw new IllegalArgumentException("Expired");
            if (!refreshTokenService.isStoredRefreshToken(refreshToken, username)) throw new IllegalArgumentException("Revoked");

            refreshTokenService.revokeRefreshToken(refreshToken);

            String newAccessToken = jwtService.generateAccessToken(userDetails);
            String newRefreshToken = refreshTokenService.createRefreshToken(userDetails);

            return RefreshTokenResponse.builder().accessToken(newAccessToken).refreshToken(newRefreshToken).tokenType("Bearer").build();
        } catch (Exception exception) {
            throw new IllegalArgumentException("Invalid or expired refresh token");
        }
    }

    private void handleFailedLogin(String username) {
        userRepository.findByUsername(username).ifPresent(user -> {
            user.setFailedLoginAttempts(user.getFailedLoginAttempts() + 1);
            if (user.getFailedLoginAttempts() >= 10) {
                user.setAccountLockedUntil(Instant.now().plus(24, java.time.temporal.ChronoUnit.HOURS));
            }
            userRepository.save(user);
        });
    }

    public void revokeToken(RefreshTokenRequest request) {
        refreshTokenService.revokeRefreshToken(request.getRefreshToken());
    }
}
