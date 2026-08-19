package com.securestream.threat;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.List;

@Repository
public interface ThreatEventRepository extends JpaRepository<ThreatEvent, Long> {

    Page<ThreatEvent> findByOrganizationIdOrderByOccurredAtDesc(Long orgId, Pageable pageable);

    List<ThreatEvent> findTop50ByOrganizationIdOrderByOccurredAtDesc(Long orgId);

    List<ThreatEvent> findTop20ByOrganizationIdOrderByOccurredAtDesc(Long orgId);

    @Query("SELECT t.severity, COUNT(t) FROM ThreatEvent t WHERE t.organization.id = :orgId GROUP BY t.severity")
    List<Object[]> countBySeverityForOrg(Long orgId);

    @Query("SELECT t.eventType, COUNT(t) FROM ThreatEvent t WHERE t.organization.id = :orgId GROUP BY t.eventType")
    List<Object[]> countByTypeForOrg(Long orgId);

    // ─── ARIA Layer 3: Z-Score Anomaly Detection ─────────────────
    long countByOrganizationIdAndOccurredAtAfter(Long orgId, Instant since);

    // ─── ARIA Layer 4: Coordinated Attack Detection ───────────────
    long countBySourceIpAndOrganizationIdAndOccurredAtAfter(String sourceIp, Long orgId, Instant since);

    @Query("SELECT COUNT(DISTINCT t.eventType) FROM ThreatEvent t " +
           "WHERE t.sourceIp = :sourceIp AND t.organization.id = :orgId AND t.occurredAt > :since")
    long countDistinctEventTypesBySourceIpAndOrgSince(String sourceIp, Long orgId, Instant since);
}
