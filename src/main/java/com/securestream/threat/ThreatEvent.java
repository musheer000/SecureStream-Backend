package com.securestream.threat;

import jakarta.persistence.*;
import lombok.Data;
import lombok.NoArgsConstructor;
import lombok.AllArgsConstructor;
import lombok.Builder;
import org.hibernate.annotations.CreationTimestamp;
import java.time.Instant;
import com.securestream.organization.Organization;
import com.securestream.user.User;

@Entity
@Table(name = "threat_events", indexes = {
    @Index(name = "idx_threat_org_severity_time", columnList = "org_id, severity, occurred_at")
})
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class ThreatEvent {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "org_id", nullable = false)
    private Organization organization;

    @Enumerated(EnumType.STRING)
    @Column(name = "event_type", nullable = false)
    private EventType eventType;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private Severity severity;

    @Column(name = "source_ip", nullable = false, length = 45)
    private String sourceIp;

    @Column(name = "target_user", length = 100)
    private String targetUser;

    @Column(nullable = false, columnDefinition = "TEXT")
    private String description;

    @Column(name = "raw_payload", columnDefinition = "JSON")
    private String rawPayload;

    @Column(name = "is_resolved", nullable = false)
    private boolean resolved = false;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "resolved_by")
    private User resolvedBy;

    @Column(name = "occurred_at", nullable = false)
    private Instant occurredAt;

    @CreationTimestamp
    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    /** ARIA Layer 1: Computed threat score 0–100. Stored at ingestion time. */
    @Column(name = "aria_score")
    private Integer ariaScore;

    /** ARIA Layer 4: True if this event was part of a coordinated multi-vector attack. */
    @Column(name = "coordinated_attack", nullable = false)
    private boolean coordinatedAttack = false;

    // Phase 7: Geo-IP Fields
    private Double latitude;
    private Double longitude;
    @Column(length = 3)
    private String countryCode;

    public enum EventType {
        BRUTE_FORCE, GEO_ANOMALY, LOGIN_FAIL, PORT_SCAN
    }

    public enum Severity {
        LOW, MEDIUM, HIGH, CRITICAL
    }
}
