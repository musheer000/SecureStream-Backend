package com.securestream.threat;

import com.securestream.organization.Organization;
import com.securestream.organization.OrganizationRepository;
import com.securestream.user.User;
import com.securestream.user.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class AuditLogService {

    private final AuditLogRepository auditLogRepository;
    private final UserRepository userRepository;
    private final OrganizationRepository organizationRepository;

    public void log(Long orgId, String actorUsername, String action, String targetEntity, Long targetId, String details) {
        try {
            Organization org = organizationRepository.findById(orgId).orElse(null);
            User actor = userRepository.findByUsername(actorUsername).orElse(null);
            if (org == null || actor == null) return;

            AuditLog entry = AuditLog.builder()
                    .organization(org)
                    .actor(actor)
                    .action(action)
                    .targetEntity(targetEntity)
                    .targetId(targetId)
                    .details(details)
                    .build();
            auditLogRepository.save(entry);
        } catch (Exception e) {
            // Never crash a caller due to audit failure
        }
    }
}
