package com.securestream.behavior;

import jakarta.persistence.*;
import lombok.*;
import org.hibernate.annotations.CreationTimestamp;

import java.time.Instant;

@Entity
@Table(name = "login_activity", indexes = {
    @Index(name = "idx_login_user", columnList = "username"),
    @Index(name = "idx_login_org",  columnList = "org_id"),
    @Index(name = "idx_login_time", columnList = "logged_at")
})
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class LoginActivity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "username", nullable = false, length = 80)
    private String username;

    @Column(name = "org_id")
    private Long orgId;

    @Column(name = "source_ip", length = 50)
    private String sourceIp;

    @Column(name = "country_code", length = 5)
    private String countryCode;

    @Column(name = "success", nullable = false)
    private boolean success;

    /** Hour-of-day (0-23, UTC) when the login occurred — for heatmap */
    @Column(name = "hour_of_day", nullable = false)
    private int hourOfDay;

    /** Day-of-week (1=Mon … 7=Sun) */
    @Column(name = "day_of_week", nullable = false)
    private int dayOfWeek;

    /** Was this login outside the user's normal working hours (08-22 UTC)? */
    @Column(name = "off_hours", nullable = false)
    private boolean offHours;

    @CreationTimestamp
    @Column(name = "logged_at", nullable = false, updatable = false)
    private Instant loggedAt;
}
