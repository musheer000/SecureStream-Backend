package com.securestream.threat;

import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;
import lombok.Builder;
import lombok.Data;
import java.util.List;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api/v1/audit")
public class AuditLogController {

    private final AuditLogRepository auditLogRepository;

    public AuditLogController(AuditLogRepository auditLogRepository) {
        this.auditLogRepository = auditLogRepository;
    }

    @GetMapping
    @PreAuthorize("hasRole('ADMIN')")
    @Transactional(readOnly = true)
    public ResponseEntity<List<AuditLogDTO>> getAuditLogs() {
        List<AuditLogDTO> dtos = auditLogRepository.findAllByOrderByCreatedAtDesc().stream()
                .map(log -> AuditLogDTO.builder()
                        .id(log.getId())
                        .actor(log.getActor() != null ? log.getActor().getUsername() : "System")
                        .action(log.getAction())
                        .targetEntity(log.getTargetEntity())
                        .targetId(log.getTargetId())
                        .details(log.getDetails())
                        .createdAt(log.getCreatedAt() != null ? log.getCreatedAt().toString() : null)
                        .build())
                .collect(Collectors.toList());
        return ResponseEntity.ok(dtos);
    }

    @Data @Builder
    static class AuditLogDTO {
        private Long id;
        private String actor;
        private String action;
        private String targetEntity;
        private Long targetId;
        private String details;
        private String createdAt;
    }
}
