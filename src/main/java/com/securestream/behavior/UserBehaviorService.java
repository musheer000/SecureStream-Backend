package com.securestream.behavior;

import com.securestream.intelligence.GeoIpService;
import com.securestream.notification.NotificationService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.temporal.ChronoUnit;
import java.util.*;

@Service
@RequiredArgsConstructor
@Slf4j
public class UserBehaviorService {

    private final LoginActivityRepository loginActivityRepository;
    private final GeoIpService geoIpService;
    private final NotificationService notificationService;

    // ── Record a Login Event ────────────────────────────────────────────────────
    public void recordLogin(String username, Long orgId, String sourceIp, boolean success) {
        try {
            ZonedDateTime now  = ZonedDateTime.now(ZoneOffset.UTC);
            int hour           = now.getHour();
            int dow            = now.getDayOfWeek().getValue(); // 1=Mon 7=Sun
            boolean offHours   = (hour < 7 || hour >= 23);

            GeoIpService.GeoLocation geo = geoIpService.resolveIp(sourceIp);

            LoginActivity activity = LoginActivity.builder()
                    .username(username)
                    .orgId(orgId)
                    .sourceIp(sourceIp)
                    .countryCode(geo.countryCode)
                    .success(success)
                    .hourOfDay(hour)
                    .dayOfWeek(dow)
                    .offHours(offHours)
                    .build();

            loginActivityRepository.save(activity);

            // Fire off-hours notification
            if (success && offHours) {
                notificationService.createAndBroadcast(orgId, "HIGH_RISK",
                    "🌙 Off-Hours Login Detected",
                    "User '" + username + "' logged in at " + hour + ":00 UTC from " + geo.countryCode,
                    "username=" + username + ",hour=" + hour);
            }

            // Multiple failures in last 10 min
            Instant tenMinAgo = Instant.now().minus(10, ChronoUnit.MINUTES);
            long recentFails = loginActivityRepository
                    .countByUsernameAndSuccessFalseAndLoggedAtAfter(username, tenMinAgo);
            if (!success && recentFails >= 3) {
                notificationService.createAndBroadcast(orgId, "CRITICAL_THREAT",
                    "🔐 Brute-Force Detected on Account",
                    "User '" + username + "' has " + recentFails + " failed login attempts in last 10 minutes from " + sourceIp,
                    "username=" + username + ",failures=" + recentFails + ",ip=" + sourceIp);
            }
        } catch (Exception e) {
            log.error("Failed to record login activity", e);
        }
    }

    // ── Analytics Dashboard Data ────────────────────────────────────────────────
    public Map<String, Object> getAnalytics(Long orgId) {
        Instant since24h = Instant.now().minus(24, ChronoUnit.HOURS);
        Instant since7d  = Instant.now().minus(7, ChronoUnit.DAYS);

        // Hourly heatmap (last 24h)
        List<Object[]> hourlyRaw = loginActivityRepository.getHourlyLoginCounts(orgId, since24h);
        Map<Integer, Long> hourlyMap = new HashMap<>();
        for (int i = 0; i < 24; i++) hourlyMap.put(i, 0L);
        for (Object[] row : hourlyRaw) hourlyMap.put(((Number) row[0]).intValue(), ((Number) row[1]).longValue());

        List<Map<String, Object>> hourly = new ArrayList<>();
        for (int h = 0; h < 24; h++) {
            Map<String, Object> p = new HashMap<>();
            p.put("hour",  String.format("%02d:00", h));
            p.put("count", hourlyMap.get(h));
            hourly.add(p);
        }

        // Per-user risk table (last 7d)
        List<Object[]> userSummaryRaw = loginActivityRepository.getUserActivitySummary(orgId, since7d);
        List<Map<String, Object>> userTable = new ArrayList<>();
        for (Object[] row : userSummaryRaw) {
            long total    = ((Number) row[1]).longValue();
            long failures = ((Number) row[2]).longValue();
            long offHrs   = ((Number) row[3]).longValue();

            double failRate    = total > 0 ? (double) failures / total * 100 : 0;
            double offHoursRate= total > 0 ? (double) offHrs   / total * 100 : 0;
            int riskScore      = (int) Math.min(100, failRate * 0.5 + offHoursRate * 0.3 + (total > 50 ? 20 : 0));
            String riskLabel   = riskScore < 20 ? "NORMAL" : riskScore < 50 ? "ELEVATED" : riskScore < 75 ? "HIGH" : "CRITICAL";

            Map<String, Object> entry = new HashMap<>();
            entry.put("username",     row[0]);
            entry.put("totalLogins",  total);
            entry.put("failures",     failures);
            entry.put("offHours",     offHrs);
            entry.put("failRate",     Math.round(failRate * 10.0) / 10.0);
            entry.put("riskScore",    riskScore);
            entry.put("riskLabel",    riskLabel);
            userTable.add(entry);
        }

        // Summary stats
        long offHoursCount = loginActivityRepository.countByOrgIdAndOffHoursTrueAndLoggedAtAfter(orgId, since24h);
        List<LoginActivity> recent = loginActivityRepository.findTop100ByOrgIdOrderByLoggedAtDesc(orgId);
        long totalLogins   = recent.size();
        long failedLogins  = recent.stream().filter(l -> !l.isSuccess()).count();

        Map<String, Object> result = new HashMap<>();
        result.put("hourlyActivity", hourly);
        result.put("userRiskTable",  userTable);
        result.put("totalLogins24h", totalLogins);
        result.put("failedLogins24h",failedLogins);
        result.put("offHoursLogins24h", offHoursCount);
        result.put("recentActivity", recent.stream().limit(20).map(l -> {
            Map<String, Object> m = new HashMap<>();
            m.put("username",    l.getUsername());
            m.put("sourceIp",    l.getSourceIp());
            m.put("countryCode", l.getCountryCode());
            m.put("success",     l.isSuccess());
            m.put("offHours",    l.isOffHours());
            m.put("loggedAt",    l.getLoggedAt().toString());
            m.put("hourOfDay",   l.getHourOfDay());
            return m;
        }).toList());

        return result;
    }
}
