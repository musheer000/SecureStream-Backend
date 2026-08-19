package com.securestream.integration;

import lombok.Data;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/v1")
@RequiredArgsConstructor
public class IntegrationController {

    private final IntegrationService integrationService;
    private final com.securestream.threat.AuditLogService auditLogService;
    private final com.securestream.user.UserRepository userRepository;

    // --- Developer Portal APIs (Secured by JWT) ---

    @GetMapping("/integration/keys/{orgId}")
    @PreAuthorize("hasAnyRole('ADMIN')")
    public ResponseEntity<List<ApiKey>> getKeys(@PathVariable Long orgId) {
        return ResponseEntity.ok(integrationService.getApiKeys(orgId));
    }

    @PostMapping("/integration/keys/{orgId}")
    @PreAuthorize("hasAnyRole('ADMIN')")
    public ResponseEntity<ApiKey> createKey(@PathVariable Long orgId, @RequestBody CreateKeyRequest req) {
        ApiKey key = integrationService.createApiKey(orgId, req.getName());
        String actor = org.springframework.security.core.context.SecurityContextHolder.getContext()
                .getAuthentication().getName();
        auditLogService.log(orgId, actor, "CREATE_API_KEY", "ApiKey", key.getId(),
                "API key created: " + req.getName());
        return ResponseEntity.ok(key);
    }

    @PatchMapping("/integration/keys/{id}/revoke")
    @PreAuthorize("hasAnyRole('ADMIN')")
    public ResponseEntity<ApiKey> revokeKey(@PathVariable Long id) {
        ApiKey key = integrationService.revokeApiKey(id);
        String actor = org.springframework.security.core.context.SecurityContextHolder.getContext()
                .getAuthentication().getName();
        auditLogService.log(key.getOrgId(), actor, "REVOKE_API_KEY", "ApiKey", key.getId(),
                "API key revoked: " + key.getName());
        return ResponseEntity.ok(key);
    }

    // --- External Integrations API (Secured by X-API-Key header, NO JWT REQUIRED) ---

    @PostMapping("/external/ingest")
    public ResponseEntity<?> externalIngest(
            @RequestHeader(value = "X-API-Key", required = false) String apiKey,
            @RequestBody String payload) {
        
        if (apiKey == null || apiKey.trim().isEmpty()) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body("Missing X-API-Key header");
        }

        boolean success = integrationService.processExternalIngest(apiKey, payload);
        if (!success) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body("Invalid or revoked API Key");
        }

        return ResponseEntity.ok().body("{\"status\":\"success\", \"message\":\"Payload accepted\"}");
    }

    @Data
    static class CreateKeyRequest {
        private String name;
    }
}
