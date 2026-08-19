package com.securestream.intelligence;

import com.securestream.threat.ThreatEvent;
import com.securestream.threat.ThreatEventRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.messaging.simp.SimpMessagingTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.OptionalDouble;

/**
 * ╔══════════════════════════════════════════════════════════╗
 * ║  ARIA — Adaptive Risk Intelligence Algorithm             ║
 * ║  A 4-layer proprietary threat scoring engine             ║
 * ║                                                          ║
 * ║  Layer 1: Static Weighted Threat Score (0–100)           ║
 * ║  Layer 2: IP Reputation & Auto-Blacklist Engine          ║
 * ║  Layer 3: Z-Score Behavioral Anomaly Detection           ║
 * ║  Layer 4: Coordinated Multi-Vector Attack Correlation    ║
 * ╚══════════════════════════════════════════════════════════╝
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class ThreatScoringEngine {

    private final IpReputationRepository ipReputationRepository;
    private final ThreatEventRepository threatEventRepository;
    private final SimpMessagingTemplate messagingTemplate;

    // ─── ARIA Thresholds ───────────────────────────────────────────
    private static final double BLACKLIST_THRESHOLD      = 80.0;
    private static final double ANOMALY_Z_THRESHOLD      = 2.5;
    private static final int    COORDINATED_ATTACK_WINDOW_MINS = 10;
    private static final int    COORDINATED_ATTACK_MIN_HITS    = 3;

    // ─── Layer 1: Severity weight map (contributes 40% of score) ───
    private static final double[] SEVERITY_WEIGHTS = { 10, 25, 55, 100 }; // LOW→CRITICAL

    // ─── Layer 1: EventType base score (contributes 25% of score) ──
    private static double eventTypeScore(ThreatEvent.EventType type) {
        return switch (type) {
            case BRUTE_FORCE -> 100;
            case PORT_SCAN   -> 80;
            case GEO_ANOMALY -> 60;
            case LOGIN_FAIL  -> 40;
        };
    }

    // ─── Layer 1: Time anomaly score (contributes 15% of score) ────
    private static double timeAnomalyScore() {
        int hour = java.time.ZonedDateTime.now(java.time.ZoneOffset.UTC).getHour();
        // Attacks at 01:00–05:00 UTC are most suspicious
        if (hour >= 1 && hour <= 5)  return 100;
        if (hour >= 22 || hour <= 8) return 60;
        return 20;
    }

    /**
     * ARIA Layer 1: Compute the static weighted score for a single threat event.
     * Score = Σ(factor × weight) → clamped to [0, 100].
     */
    public int computeAriaScore(ThreatEvent event, double ipReputationScore) {
        double severityScore = SEVERITY_WEIGHTS[event.getSeverity().ordinal()];
        double typeScore     = eventTypeScore(event.getEventType());
        double timeScore     = timeAnomalyScore();
        // IP rep contributes 20% — the higher the rep score, the more dangerous
        double ipScore       = Math.min(ipReputationScore, 100.0);

        double raw = (severityScore * 0.40)
                   + (typeScore     * 0.25)
                   + (ipScore       * 0.20)
                   + (timeScore     * 0.15);

        return (int) Math.min(Math.round(raw), 100);
    }

    /**
     * ARIA Layer 2: Update the IP reputation record for the source IP of an event.
     * Uses exponential decay + spike logic:
     *   newScore = min(100, oldScore * 0.97 + spike)
     * where spike = severityWeight * 0.3
     * Auto-blacklists when score ≥ BLACKLIST_THRESHOLD.
     */
    @Transactional
    public IpReputation updateIpReputation(ThreatEvent event) {
        String ip = event.getSourceIp();
        IpReputation rep = ipReputationRepository.findByIpAddress(ip)
            .orElseGet(() -> IpReputation.builder()
                .ipAddress(ip)
                .reputationScore(0.0)
                .totalHits(0L)
                .build());

        // Exponential spike: score decays 3% per event, then spikes by severity
        double severitySpike = SEVERITY_WEIGHTS[event.getSeverity().ordinal()] * 0.3;
        double newScore = Math.min(100.0, rep.getReputationScore() * 0.97 + severitySpike);

        rep.setReputationScore(newScore);
        rep.setTotalHits(rep.getTotalHits() + 1);
        rep.setMaxSeverityOrdinal(Math.max(rep.getMaxSeverityOrdinal(), event.getSeverity().ordinal()));

        // Assign threat label
        String label;
        boolean shouldBlacklist = newScore >= BLACKLIST_THRESHOLD;
        if      (newScore < 20)  label = "CLEAN";
        else if (newScore < 40)  label = "SUSPICIOUS";
        else if (newScore < 60)  label = "THREAT_ACTOR";
        else if (newScore < 80)  label = "HIGH_RISK";
        else                     label = "KNOWN_ATTACKER";

        rep.setThreatLabel(label);

        if (shouldBlacklist && !rep.isBlacklisted()) {
            rep.setBlacklisted(true);
            log.warn("ARIA Layer 2: AUTO-BLACKLISTED IP {} | Score: {:.1f}", ip, newScore);
            // Broadcast blacklist event via WebSocket
            broadcastBlacklist(ip, newScore, event.getOrganization().getId());
        }

        return ipReputationRepository.save(rep);
    }

    /**
     * ARIA Layer 3: Z-Score Behavioral Anomaly Detection.
     * Fetches hourly threat counts over the last 24 hours, computes
     * mean (μ) and standard deviation (σ), then returns the Z-score
     * for the current hour's count.
     *   Z = (currentCount − μ) / σ
     * A |Z| > 2.5 indicates a statistically significant surge.
     */
    public AnomalyStatus detectBehavioralAnomaly(Long orgId) {
        Instant now   = Instant.now();
        Instant since = now.minus(24, ChronoUnit.HOURS);
        Instant windowStart = now.minus(1, ChronoUnit.HOURS);

        long totalLast24h   = threatEventRepository.countByOrganizationIdAndOccurredAtAfter(orgId, since);
        long currentHourCnt = threatEventRepository.countByOrganizationIdAndOccurredAtAfter(orgId, windowStart);

        // Approximate hourly buckets: split 24h total into 24 slots
        double mu    = totalLast24h / 24.0;
        double sigma = Math.max(1.0, Math.sqrt(mu)); // Poisson-approximated σ = √μ

        double zScore = (currentHourCnt - mu) / sigma;

        boolean isSurge = Math.abs(zScore) > ANOMALY_Z_THRESHOLD;

        return new AnomalyStatus(
            orgId,
            currentHourCnt,
            mu,
            sigma,
            zScore,
            isSurge,
            isSurge ? "SURGE_DETECTED" : "NORMAL",
            now
        );
    }

    /**
     * ARIA Layer 4: Coordinated Attack Correlation.
     * Checks if a single source IP has generated ≥ COORDINATED_ATTACK_MIN_HITS events
     * across multiple distinct event types within the last COORDINATED_ATTACK_WINDOW_MINS.
     * This indicates a multi-vector, coordinated attack campaign.
     */
    public boolean detectCoordinatedAttack(String sourceIp, Long orgId) {
        Instant windowStart = Instant.now().minus(COORDINATED_ATTACK_WINDOW_MINS, ChronoUnit.MINUTES);
        long recentHits = threatEventRepository
            .countBySourceIpAndOrganizationIdAndOccurredAtAfter(sourceIp, orgId, windowStart);
        long distinctTypes = threatEventRepository
            .countDistinctEventTypesBySourceIpAndOrgSince(sourceIp, orgId, windowStart);

        return recentHits >= COORDINATED_ATTACK_MIN_HITS && distinctTypes >= 2;
    }

    /**
     * Compute the aggregate org-wide risk score.
     * Weighted average of the ARIA scores of the last 20 events,
     * with exponential recency bias (more recent events have higher weight).
     */
    public OrgRiskScore computeOrgRiskScore(Long orgId) {
        List<ThreatEvent> recent = threatEventRepository.findTop20ByOrganizationIdOrderByOccurredAtDesc(orgId);
        if (recent.isEmpty()) return new OrgRiskScore(orgId, 0, "SECURE", 0);

        double weightedSum = 0;
        double totalWeight = 0;
        for (int i = 0; i < recent.size(); i++) {
            double weight = Math.pow(0.85, i); // Exponential decay: newest event weight=1.0
            int score = (recent.get(i).getAriaScore() != null) ? recent.get(i).getAriaScore() : 0;
            weightedSum += score * weight;
            totalWeight += weight;
        }

        int orgScore = (int) Math.round(weightedSum / totalWeight);
        String riskLevel = orgScore < 30 ? "SECURE"
                         : orgScore < 55 ? "ELEVATED"
                         : orgScore < 75 ? "HIGH_RISK"
                         : "CRITICAL";

        long blacklistCount = ipReputationRepository.countByBlacklistedTrue();

        return new OrgRiskScore(orgId, orgScore, riskLevel, blacklistCount);
    }

    private void broadcastBlacklist(String ip, double score, Long orgId) {
        try {
            messagingTemplate.convertAndSend(
                "/topic/intelligence/" + orgId,
                java.util.Map.of(
                    "event", "IP_BLACKLISTED",
                    "ip", ip,
                    "score", score,
                    "timestamp", Instant.now().toString()
                )
            );
        } catch (Exception e) {
            log.warn("Failed to broadcast blacklist event: {}", e.getMessage());
        }
    }

    // ─── Inner DTOs ───────────────────────────────────────────────

    public record AnomalyStatus(
        Long orgId,
        long currentHourCount,
        double baselineMean,
        double baselineStdDev,
        double zScore,
        boolean surge,
        String status,
        Instant timestamp
    ) {}

    public record OrgRiskScore(
        Long orgId,
        int score,
        String riskLevel,
        long blacklistedIpCount
    ) {}
}
