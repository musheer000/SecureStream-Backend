package com.securestream.threat;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securestream.organization.Organization;
import com.securestream.organization.OrganizationRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.messaging.simp.SimpMessagingTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Random;

@Service
@RequiredArgsConstructor
@Slf4j
public class ThreatSimulatorService {

    private final SimpMessagingTemplate messagingTemplate;
    private final ThreatEventRepository threatEventRepository;
    private final OrganizationRepository organizationRepository;
    private final ObjectMapper objectMapper;
    private final com.securestream.intelligence.ThreatScoringEngine threatScoringEngine;
    private final com.securestream.intelligence.GeoIpService geoIpService;
    private final com.securestream.notification.NotificationService notificationService;
    private final com.securestream.incident.IncidentService incidentService;
    private final com.securestream.integration.IntegrationService integrationService;

    private final Random random = new Random();

    private static final String[] ATTACKER_IP_PREFIXES = {
        "103.21.", "45.227.", "185.220.", "194.165.", "77.83.",
        "91.196.", "213.32.", "178.128.", "167.99.", "34.77."
    };

    private static final String[] TARGET_USERS = {
        "admin", "root", "sysadmin", "database_user", "service_account",
        "api_gateway", "backup_agent", "monitor_bot", "internal_user"
    };

    private static final Map<ThreatEvent.EventType, String[]> DESCRIPTIONS = Map.of(
        ThreatEvent.EventType.BRUTE_FORCE, new String[]{
            "Repeated authentication failure detected from foreign IP.",
            "Credential stuffing attack vector identified on SSH port.",
            "Rate-limited login burst exceeding threshold on /auth/login.",
            "Dictionary attack pattern detected in access logs."
        },
        ThreatEvent.EventType.GEO_ANOMALY, new String[]{
            "Login from a new geographic region outside baseline behavior.",
            "Session origin flagged: country code mismatch from established profile.",
            "Impossible travel detected: 2 logins from distant countries within 30 mins.",
            "Tor exit node IP detected in connection source."
        },
        ThreatEvent.EventType.LOGIN_FAIL, new String[]{
            "Authentication failed: invalid password hash comparison.",
            "MFA challenge not completed within timeout window.",
            "Token replay attack detected — nonce already consumed.",
            "Expired session token used for access attempt."
        },
        ThreatEvent.EventType.PORT_SCAN, new String[]{
            "Sequential TCP SYN packets detected across port range 1–1024.",
            "UDP flood targeting high-numbered ports from suspect IP.",
            "NMAP-style OS fingerprinting probe detected on perimeter.",
            "Aggressive port enumeration triggering IDS threshold."
        }
    );

    @Scheduled(fixedDelay = 4000)
    public void simulateAndBroadcastThreat() {
        List<Organization> orgs = organizationRepository.findAll();
        if (orgs.isEmpty()) return;

        for (Organization org : orgs) {
            ThreatEvent event = generateThreatEvent(org);
            
            // --- ARIA Engine Processing ---
            com.securestream.intelligence.IpReputation ipRep = threatScoringEngine.updateIpReputation(event);
            int ariaScore = threatScoringEngine.computeAriaScore(event, ipRep.getReputationScore());
            boolean isCoordinated = threatScoringEngine.detectCoordinatedAttack(event.getSourceIp(), org.getId());
            
            event.setAriaScore(ariaScore);
            event.setCoordinatedAttack(isCoordinated);
            
            threatEventRepository.save(event);

            // ── Phase 8: Fire Notifications ─────────────────────────────────
            if (event.getSeverity() == ThreatEvent.Severity.CRITICAL) {
                notificationService.createAndBroadcast(
                    org.getId(), "CRITICAL_THREAT",
                    "🚨 Critical Threat Detected",
                    event.getEventType().name().replace("_", " ") + " from " + event.getSourceIp() + " [" + event.getCountryCode() + "]",
                    "ip=" + event.getSourceIp() + ",score=" + ariaScore
                );
                // Phase 10: Auto-create Incident
                incidentService.createIncident(
                    org.getId(),
                    "Critical: " + event.getEventType().name().replace("_", " "),
                    "Auto-generated incident from critical threat event. Source IP: " + event.getSourceIp() + ", Country: " + event.getCountryCode(),
                    com.securestream.incident.Incident.Severity.CRITICAL,
                    event.getId()
                );
            }
            if (isCoordinated) {
                notificationService.createAndBroadcast(
                    org.getId(), "COORDINATED",
                    "⚡ Coordinated Attack Detected",
                    "Multi-vector campaign from " + event.getSourceIp() + " — ARIA Score: " + ariaScore,
                    "ip=" + event.getSourceIp() + ",score=" + ariaScore
                );
            }
            if (ariaScore >= 85) {
                notificationService.createAndBroadcast(
                    org.getId(), "HIGH_RISK",
                    "🔴 High-Risk IP Flagged",
                    "IP " + event.getSourceIp() + " reached ARIA score " + ariaScore + "/100 — near blacklist threshold",
                    "ip=" + event.getSourceIp() + ",score=" + ariaScore
                );
            }

            try {
                // Broadcast to topic scoped per org for multi-tenant isolation
                messagingTemplate.convertAndSend("/topic/threats/" + org.getId(), event);
            } catch (Exception e) {
                // Ignore disconnects
            }

            // Phase 11: Simulate external API ingest
            try {
                List<com.securestream.integration.ApiKey> keys = integrationService.getApiKeys(org.getId());
                if (!keys.isEmpty()) {
                    com.securestream.integration.ApiKey activeKey = keys.stream()
                        .filter(k -> k.getStatus() == com.securestream.integration.ApiKey.Status.ACTIVE)
                        .findFirst().orElse(null);
                    if (activeKey != null && random.nextBoolean()) {
                        String payload = "{\"log_type\":\"" + event.getEventType() + "\",\"ip\":\"" + event.getSourceIp() + "\"}";
                        integrationService.processExternalIngest(activeKey.getKeySecret(), payload);
                    }
                }
            } catch(Exception e) { }
        }
    }

    private ThreatEvent generateThreatEvent(Organization org) {
        ThreatEvent.EventType type = randomEnum(ThreatEvent.EventType.values());
        ThreatEvent.Severity severity = weightedSeverity();
        String[] descs = DESCRIPTIONS.get(type);
        String description = descs[random.nextInt(descs.length)];
        String sourceIp = ATTACKER_IP_PREFIXES[random.nextInt(ATTACKER_IP_PREFIXES.length)]
                + (random.nextInt(254) + 1) + "." + (random.nextInt(254) + 1);
        String targetUser = TARGET_USERS[random.nextInt(TARGET_USERS.length)];

        String rawPayload = buildRawPayload(type, severity, sourceIp, targetUser);

        com.securestream.intelligence.GeoIpService.GeoLocation geo = geoIpService.resolveIp(sourceIp);

        return ThreatEvent.builder()
                .organization(org)
                .eventType(type)
                .severity(severity)
                .sourceIp(sourceIp)
                .targetUser(targetUser)
                .description(description)
                .rawPayload(rawPayload)
                .resolved(false)
                .occurredAt(Instant.now())
                .latitude(geo.lat)
                .longitude(geo.lng)
                .countryCode(geo.countryCode)
                .build();
    }

    // Weighted severity: CRITICAL is rare, LOW is most common
    private ThreatEvent.Severity weightedSeverity() {
        int roll = random.nextInt(100);
        if (roll < 45) return ThreatEvent.Severity.LOW;
        if (roll < 75) return ThreatEvent.Severity.MEDIUM;
        if (roll < 92) return ThreatEvent.Severity.HIGH;
        return ThreatEvent.Severity.CRITICAL;
    }

    private <T> T randomEnum(T[] values) {
        return values[random.nextInt(values.length)];
    }

    private String buildRawPayload(ThreatEvent.EventType type, ThreatEvent.Severity severity, String sourceIp, String targetUser) {
        try {
            return objectMapper.writeValueAsString(Map.of(
                "event_type", type.name(),
                "severity", severity.name(),
                "source_ip", sourceIp,
                "target_user", targetUser,
                "timestamp", Instant.now().toString(),
                "protocol", type == ThreatEvent.EventType.PORT_SCAN ? "TCP/UDP" : "HTTPS",
                "attempts", random.nextInt(50) + 1
            ));
        } catch (JsonProcessingException e) {
            return "{}";
        }
    }
}
