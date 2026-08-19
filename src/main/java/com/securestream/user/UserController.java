package com.securestream.user;

import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1")
public class UserController {

    private final UserRepository userRepository;

    public UserController(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    // Protected API: Accessible by any authenticated user
    @GetMapping("/users/me")
    public ResponseEntity<?> getCurrentUser(@AuthenticationPrincipal UserDetails userDetails) {
        User user = userRepository.findByUsername(userDetails.getUsername())
                .orElseThrow(() -> new IllegalArgumentException("User not found"));

        Map<String, Object> response = new HashMap<>();
        response.put("id", user.getId());
        response.put("username", user.getUsername());
        response.put("email", user.getEmail());
        response.put("role", user.getRole().name());
        response.put("active", user.isActive());
        response.put("createdAt", user.getCreatedAt());
        response.put("lastLogin", user.getLastLogin());
        return ResponseEntity.ok(response);
    }

    // Protected & Role Secured API: Accessible ONLY by ROLE_ADMIN or ROLE_ANALYST
    @GetMapping("/analyst/threats")
    @PreAuthorize("hasAnyRole('ADMIN', 'ANALYST')")
    public ResponseEntity<?> getThreatFeed() {
        Map<String, Object> response = new HashMap<>();
        response.put("status", "SUCCESS");
        response.put("message", "Secured Threat Stream Feed Accessed Successfully");
        response.put("threatCount", 42);
        response.put("severityAlerts", List.of("BRUTE_FORCE_DETECTED", "GEO_ANOMALY_HIGH"));
        return ResponseEntity.ok(response);
    }

    // Protected & Role Secured API: Accessible ONLY by ROLE_ADMIN
    @GetMapping("/admin/dashboard")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<?> getAdminDashboard() {
        Map<String, Object> response = new HashMap<>();
        response.put("status", "SUCCESS");
        response.put("message", "Super Admin System Controls Accessed");
        response.put("totalUsers", userRepository.count());
        response.put("allUsers", userRepository.findAll().stream().map(u -> Map.of(
                "id", u.getId(),
                "username", u.getUsername(),
                "email", u.getEmail(),
                "role", u.getRole().name(),
                "active", u.isActive()
        )).toList());
        return ResponseEntity.ok(response);
    }

    @PatchMapping("/users/{id}/role")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<?> updateUserRole(@PathVariable Long id, @RequestBody Map<String, String> body) {
        User user = userRepository.findById(id).orElseThrow(() -> new IllegalArgumentException("User not found"));
        user.setRole(Role.valueOf(body.get("role")));
        userRepository.save(user);
        return ResponseEntity.ok().build();
    }

    @PatchMapping("/users/{id}/status")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<?> updateUserStatus(@PathVariable Long id, @RequestBody Map<String, Boolean> body) {
        User user = userRepository.findById(id).orElseThrow(() -> new IllegalArgumentException("User not found"));
        user.setActive(body.get("active"));
        userRepository.save(user);
        return ResponseEntity.ok().build();
    }

    @DeleteMapping("/users/{id}")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<?> deleteUser(@PathVariable Long id,
            @AuthenticationPrincipal UserDetails requester) {
        User target = userRepository.findById(id).orElseThrow(() -> new IllegalArgumentException("User not found"));
        // Prevent deleting another ADMIN or yourself
        if (target.getRole() == Role.ADMIN) {
            return ResponseEntity.badRequest().body(java.util.Map.of("error", "Cannot delete an ADMIN account."));
        }
        userRepository.delete(target);
        return ResponseEntity.ok(java.util.Map.of("message", "User deleted successfully."));
    }
}

