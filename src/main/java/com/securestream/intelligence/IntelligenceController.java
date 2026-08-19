package com.securestream.intelligence;

import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/intelligence")
@RequiredArgsConstructor
public class IntelligenceController {

    private final IpReputationRepository ipReputationRepository;
    private final ThreatScoringEngine scoringEngine;

    /** Top 10 highest-risk IPs currently tracked (not yet blacklisted). */
    @GetMapping("/ip-leaderboard")
    @PreAuthorize("hasAnyRole('ADMIN', 'ANALYST')")
    public ResponseEntity<List<IpReputation>> getIpLeaderboard() {
        return ResponseEntity.ok(ipReputationRepository.findTop10ByBlacklistedFalseOrderByReputationScoreDesc());
    }

    /** All auto-blacklisted IPs. */
    @GetMapping("/blacklist")
    @PreAuthorize("hasAnyRole('ADMIN', 'ANALYST')")
    public ResponseEntity<List<IpReputation>> getBlacklist() {
        return ResponseEntity.ok(ipReputationRepository.findByBlacklistedTrueOrderByLastSeenDesc());
    }

    /** Manually unban an IP (Admin only). */
    @PatchMapping("/blacklist/{id}/unban")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<?> unbanIp(@PathVariable Long id) {
        return ipReputationRepository.findById(id).map(rep -> {
            rep.setBlacklisted(false);
            rep.setReputationScore(rep.getReputationScore() * 0.5); // halve the score on pardon
            rep.setThreatLabel("PARDONED");
            ipReputationRepository.save(rep);
            return ResponseEntity.ok(Map.of("status", "UNBANNED", "ip", rep.getIpAddress()));
        }).orElse(ResponseEntity.notFound().build());
    }

    /** ARIA Layer 3: Z-Score anomaly status for an org. */
    @GetMapping("/anomaly-status/{orgId}")
    @PreAuthorize("hasAnyRole('ADMIN', 'ANALYST')")
    public ResponseEntity<ThreatScoringEngine.AnomalyStatus> getAnomalyStatus(@PathVariable Long orgId) {
        return ResponseEntity.ok(scoringEngine.detectBehavioralAnomaly(orgId));
    }

    /** Org-wide aggregate ARIA risk score. */
    @GetMapping("/org-score/{orgId}")
    @PreAuthorize("hasAnyRole('ADMIN', 'ANALYST')")
    public ResponseEntity<ThreatScoringEngine.OrgRiskScore> getOrgScore(@PathVariable Long orgId) {
        return ResponseEntity.ok(scoringEngine.computeOrgRiskScore(orgId));
    }

    /** Summary stats for the intelligence dashboard. */
    @GetMapping("/summary/{orgId}")
    @PreAuthorize("hasAnyRole('ADMIN', 'ANALYST')")
    public ResponseEntity<Map<String, Object>> getSummary(@PathVariable Long orgId) {
        ThreatScoringEngine.OrgRiskScore orgScore = scoringEngine.computeOrgRiskScore(orgId);
        ThreatScoringEngine.AnomalyStatus anomaly = scoringEngine.detectBehavioralAnomaly(orgId);
        long totalTracked   = ipReputationRepository.count();
        long blacklisted    = ipReputationRepository.countByBlacklistedTrue();

        return ResponseEntity.ok(Map.of(
            "orgScore",       orgScore,
            "anomalyStatus",  anomaly,
            "totalIpsTracked", totalTracked,
            "blacklistedCount", blacklisted
        ));
    }
}
