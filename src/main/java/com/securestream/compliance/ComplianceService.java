package com.securestream.compliance;

import com.securestream.organization.OrganizationRepository;
import com.securestream.threat.ThreatEventRepository;
import com.securestream.threat.ThreatEvent;
import com.securestream.threat.AuditLogRepository;
import com.securestream.incident.IncidentRepository;
import com.securestream.incident.Incident;
import com.securestream.user.UserRepository;
import lombok.Builder;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import org.springframework.messaging.simp.SimpMessagingTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;

@Service
@RequiredArgsConstructor
public class ComplianceService {

    private final ThreatEventRepository threatEventRepository;
    private final AuditLogRepository auditLogRepository;
    private final IncidentRepository incidentRepository;
    private final UserRepository userRepository;
    private final OrganizationRepository organizationRepository;
    private final SimpMessagingTemplate messagingTemplate;

    /**
     * Compute a live ComplianceReport for the given org.
     * Scores are derived from real platform data across all phases.
     */
    public ComplianceReport computeReport(Long orgId) {
        Instant now = Instant.now();
        Instant last24h = now.minus(24, ChronoUnit.HOURS);
        Instant last7d  = now.minus(7,  ChronoUnit.DAYS);

        // ── 1. Threat Control Score (Phase 2, 5) ─────────────────────
        List<ThreatEvent> recentThreats = threatEventRepository.findAll().stream()
                .filter(t -> t.getOrganization().getId().equals(orgId))
                .filter(t -> t.getOccurredAt().isAfter(last24h))
                .toList();
        long criticalCount = recentThreats.stream().filter(t -> t.getSeverity() == ThreatEvent.Severity.CRITICAL).count();
        long resolvedCount = recentThreats.stream().filter(ThreatEvent::isResolved).count();
        long totalCount    = recentThreats.size();
        double resolutionRate = totalCount == 0 ? 1.0 : (double) resolvedCount / totalCount;
        int threatControlScore = (int) Math.max(0, Math.min(100,
                100 - (criticalCount * 15) + (resolutionRate * 20) - (Math.max(0, totalCount - 5) * 2)
        ));

        // ── 2. Incident Response Score (Phase 10) ────────────────────
        List<Incident> incidents = incidentRepository.findByOrgIdOrderByCreatedAtDesc(orgId);
        long openCritical = incidents.stream()
                .filter(i -> i.getStatus() == Incident.Status.OPEN && i.getSeverity() == Incident.Severity.CRITICAL)
                .count();
        long resolved7d = incidents.stream()
                .filter(i -> i.getStatus() == Incident.Status.RESOLVED || i.getStatus() == Incident.Status.CLOSED)
                .filter(i -> i.getUpdatedAt() != null && i.getUpdatedAt().isAfter(last7d))
                .count();
        int incidentScore = (int) Math.max(0, Math.min(100,
                85 - (openCritical * 20) + (resolved7d * 5)
        ));

        // ── 3. Audit & Logging Score (Phase 3, Audit Logs) ───────────
        long auditCount = auditLogRepository.count();
        int auditScore = auditCount > 50 ? 100 : auditCount > 20 ? 85 : auditCount > 5 ? 70 : 50;

        // ── 4. Access Control Score (Phase 1, 4) ─────────────────────
        long totalUsers  = userRepository.count();
        long activeUsers = userRepository.findAll().stream().filter(u -> u.isActive()).count();
        long adminCount  = userRepository.findAll().stream()
                .filter(u -> u.getRole() != null && u.getRole().name().equals("ADMIN")).count();
        double adminRatio = totalUsers == 0 ? 0 : (double) adminCount / totalUsers;
        int accessScore = (int) Math.max(0, Math.min(100,
                100 - (adminRatio > 0.3 ? 25 : 0) - (totalUsers == 0 ? 20 : 0)
        ));

        // ── 5. Overall Score (weighted average) ──────────────────────
        int overallScore = (int) (
                threatControlScore * 0.35 +
                incidentScore      * 0.30 +
                auditScore         * 0.20 +
                accessScore        * 0.15
        );

        String grade = overallScore >= 90 ? "A" : overallScore >= 75 ? "B" : overallScore >= 60 ? "C" : overallScore >= 40 ? "D" : "F";
        String riskLevel = overallScore >= 80 ? "LOW" : overallScore >= 60 ? "MODERATE" : overallScore >= 40 ? "HIGH" : "CRITICAL";

        return ComplianceReport.builder()
                .orgId(orgId)
                .overallScore(overallScore)
                .grade(grade)
                .riskLevel(riskLevel)
                .threatControlScore(threatControlScore)
                .incidentResponseScore(incidentScore)
                .auditLoggingScore(auditScore)
                .accessControlScore(accessScore)
                .openCriticalIncidents((int) openCritical)
                .criticalThreats24h((int) criticalCount)
                .totalThreats24h((int) totalCount)
                .resolvedThreats24h((int) resolvedCount)
                .totalUsers((int) totalUsers)
                .totalAuditEvents((int) auditCount)
                .computedAt(Instant.now().toString())
                .build();
    }

    /** Broadcast live compliance updates every 30 seconds */
    @Scheduled(fixedRate = 30000)
    public void broadcastCompliance() {
        organizationRepository.findAll().forEach(org -> {
            try {
                ComplianceReport report = computeReport(org.getId());
                messagingTemplate.convertAndSend("/topic/compliance/" + org.getId(), report);
            } catch (Exception ignored) {}
        });
    }

    @Data
    @Builder
    public static class ComplianceReport {
        private Long orgId;
        private int overallScore;
        private String grade;
        private String riskLevel;
        private int threatControlScore;
        private int incidentResponseScore;
        private int auditLoggingScore;
        private int accessControlScore;
        private int openCriticalIncidents;
        private int criticalThreats24h;
        private int totalThreats24h;
        private int resolvedThreats24h;
        private int totalUsers;
        private int totalAuditEvents;
        private String computedAt;
    }
}
