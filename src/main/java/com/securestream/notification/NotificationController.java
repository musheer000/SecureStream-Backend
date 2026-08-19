package com.securestream.notification;

import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/notifications")
@RequiredArgsConstructor
public class NotificationController {

    private final NotificationRepository notificationRepository;
    private final NotificationService notificationService;

    @GetMapping("/org/{orgId}")
    @PreAuthorize("hasAnyRole('ADMIN', 'ANALYST', 'VIEWER')")
    public ResponseEntity<List<Notification>> getNotifications(@PathVariable Long orgId) {
        return ResponseEntity.ok(notificationRepository.findTop50ByOrgIdOrderByCreatedAtDesc(orgId));
    }

    @GetMapping("/org/{orgId}/unread-count")
    @PreAuthorize("hasAnyRole('ADMIN', 'ANALYST', 'VIEWER')")
    public ResponseEntity<Map<String, Long>> getUnreadCount(@PathVariable Long orgId) {
        long count = notificationRepository.countByOrgIdAndReadFalse(orgId);
        return ResponseEntity.ok(Map.of("unreadCount", count));
    }

    @PatchMapping("/{id}/read")
    @PreAuthorize("hasAnyRole('ADMIN', 'ANALYST', 'VIEWER')")
    public ResponseEntity<Void> markRead(@PathVariable Long id) {
        notificationService.markRead(id);
        return ResponseEntity.ok().build();
    }

    @PatchMapping("/org/{orgId}/read-all")
    @PreAuthorize("hasAnyRole('ADMIN', 'ANALYST', 'VIEWER')")
    public ResponseEntity<Void> markAllRead(@PathVariable Long orgId) {
        notificationService.markAllRead(orgId);
        return ResponseEntity.ok().build();
    }
}
