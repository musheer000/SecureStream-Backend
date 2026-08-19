package com.securestream.threat;

import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/threats")
@RequiredArgsConstructor
public class ThreatController {

    private final ThreatService threatService;

    @GetMapping("/org/{orgId}")
    @PreAuthorize("hasAnyRole('ANALYST','ADMIN','VIEWER')")
    public ResponseEntity<List<ThreatEvent>> getThreats(@PathVariable Long orgId) {
        return ResponseEntity.ok(threatService.getRecentThreats(orgId));
    }

    @GetMapping("/org/{orgId}/summary/severity")
    @PreAuthorize("hasAnyRole('ANALYST','ADMIN','VIEWER')")
    public ResponseEntity<Map<String, Long>> getSeveritySummary(@PathVariable Long orgId) {
        return ResponseEntity.ok(threatService.getSeveritySummary(orgId));
    }

    @GetMapping("/org/{orgId}/summary/type")
    @PreAuthorize("hasAnyRole('ANALYST','ADMIN','VIEWER')")
    public ResponseEntity<Map<String, Long>> getTypeSummary(@PathVariable Long orgId) {
        return ResponseEntity.ok(threatService.getTypeSummary(orgId));
    }

    @PatchMapping("/{id}/resolve")
    @PreAuthorize("hasAnyRole('ANALYST','ADMIN')")
    public ResponseEntity<ThreatEvent> resolveThreat(@PathVariable Long id, Authentication auth) {
        return ResponseEntity.ok(threatService.resolveThreat(id, auth.getName()));
    }
}
