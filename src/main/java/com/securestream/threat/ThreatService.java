package com.securestream.threat;

import com.securestream.user.User;
import com.securestream.user.UserRepository;
import jakarta.persistence.EntityNotFoundException;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

@Service
@RequiredArgsConstructor
public class ThreatService {

    private final ThreatEventRepository threatEventRepository;
    private final AuditLogRepository auditLogRepository;
    private final UserRepository userRepository;

    public List<ThreatEvent> getRecentThreats(Long orgId) {
        return threatEventRepository.findTop50ByOrganizationIdOrderByOccurredAtDesc(orgId);
    }

    public Map<String, Long> getSeveritySummary(Long orgId) {
        List<Object[]> rows = threatEventRepository.countBySeverityForOrg(orgId);
        Map<String, Long> result = new HashMap<>();
        for (Object[] row : rows) {
            result.put(row[0].toString(), (Long) row[1]);
        }
        return result;
    }

    public Map<String, Long> getTypeSummary(Long orgId) {
        List<Object[]> rows = threatEventRepository.countByTypeForOrg(orgId);
        Map<String, Long> result = new HashMap<>();
        for (Object[] row : rows) {
            result.put(row[0].toString(), (Long) row[1]);
        }
        return result;
    }

    @Transactional
    public ThreatEvent resolveThreat(Long threatId, String resolverUsername) {
        ThreatEvent threat = threatEventRepository.findById(threatId)
                .orElseThrow(() -> new EntityNotFoundException("Threat not found: " + threatId));

        User resolver = userRepository.findByUsername(resolverUsername)
                .orElseThrow(() -> new UsernameNotFoundException("User not found: " + resolverUsername));

        threat.setResolved(true);
        threat.setResolvedBy(resolver);
        threatEventRepository.save(threat);

        AuditLog log = AuditLog.builder()
                .organization(threat.getOrganization())
                .actor(resolver)
                .action("RESOLVE_THREAT")
                .targetEntity("ThreatEvent")
                .targetId(threat.getId())
                .details("Threat [" + threat.getEventType() + " | " + threat.getSeverity() + "] resolved by " + resolverUsername)
                .build();
        auditLogRepository.save(log);

        return threat;
    }
}
