package com.securestream.incident;

import com.securestream.user.User;
import jakarta.persistence.*;
import lombok.*;
import org.hibernate.annotations.CreationTimestamp;
import org.hibernate.annotations.UpdateTimestamp;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

@Entity
@Table(name = "incidents")
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class Incident {

    public enum Status { OPEN, IN_PROGRESS, RESOLVED, CLOSED }
    public enum Severity { LOW, MEDIUM, HIGH, CRITICAL }

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false)
    private String title;

    @Column(columnDefinition = "TEXT")
    private String description;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private Severity severity;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private Status status;

    @Column(name = "org_id", nullable = false)
    private Long orgId;

    @Column(name = "threat_event_id")
    private Long threatEventId;

    @Column(name = "assigned_to")
    private String assignedTo; // username

    @Column(columnDefinition = "TEXT")
    private String playbookActions; // JSON array or newline separated string of actions

    @OneToMany(mappedBy = "incidentId", cascade = CascadeType.ALL, fetch = FetchType.EAGER)
    @Builder.Default
    private List<IncidentNote> notes = new ArrayList<>();

    @CreationTimestamp
    @Column(name = "created_at", updatable = false)
    private Instant createdAt;

    @UpdateTimestamp
    @Column(name = "updated_at")
    private Instant updatedAt;
}
