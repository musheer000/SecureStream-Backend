package com.securestream.intelligence;

import jakarta.persistence.*;
import lombok.*;
import org.hibernate.annotations.CreationTimestamp;
import org.hibernate.annotations.UpdateTimestamp;

import java.time.Instant;

@Entity
@Table(name = "ip_reputation", indexes = {
    @Index(name = "idx_ip_rep_score", columnList = "reputation_score DESC"),
    @Index(name = "idx_ip_rep_blacklisted", columnList = "blacklisted")
})
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class IpReputation {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "ip_address", nullable = false, unique = true, length = 45)
    private String ipAddress;

    /** ARIA reputation score: 0 (clean) → 100 (known attacker). Auto-blacklisted at ≥ 80. */
    @Column(name = "reputation_score", nullable = false)
    @Builder.Default
    private double reputationScore = 0.0;

    /** Total number of threat events originating from this IP. */
    @Column(name = "total_hits", nullable = false)
    @Builder.Default
    private long totalHits = 0L;

    /** Count of distinct event types triggered by this IP (used for coordinated-attack detection). */
    @Column(name = "distinct_event_types", nullable = false)
    @Builder.Default
    private int distinctEventTypes = 0;

    /** Highest severity ever seen from this IP (stored as ordinal: LOW=0 ... CRITICAL=3). */
    @Column(name = "max_severity_ordinal", nullable = false)
    @Builder.Default
    private int maxSeverityOrdinal = 0;

    /** Whether this IP has been automatically blacklisted by the ARIA engine. */
    @Column(nullable = false)
    @Builder.Default
    private boolean blacklisted = false;

    /** ARIA label assigned to this IP based on its score range. */
    @Column(name = "threat_label", length = 30)
    @Builder.Default
    private String threatLabel = "CLEAN";

    @CreationTimestamp
    @Column(name = "first_seen", nullable = false, updatable = false)
    private Instant firstSeen;

    @UpdateTimestamp
    @Column(name = "last_seen", nullable = false)
    private Instant lastSeen;
}
