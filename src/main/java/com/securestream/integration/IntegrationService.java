package com.securestream.integration;

import lombok.Builder;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import org.springframework.messaging.simp.SimpMessagingTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

@Service
@RequiredArgsConstructor
public class IntegrationService {

    private final ApiKeyRepository apiKeyRepository;
    private final SimpMessagingTemplate messagingTemplate;

    public List<ApiKey> getApiKeys(Long orgId) {
        return apiKeyRepository.findByOrgIdOrderByCreatedAtDesc(orgId);
    }

    @Transactional
    public ApiKey createApiKey(Long orgId, String name) {
        String secret = "sk_live_" + UUID.randomUUID().toString().replace("-", "");
        String prefix = secret.substring(0, 12) + "..." + secret.substring(secret.length() - 4);

        ApiKey key = ApiKey.builder()
                .orgId(orgId)
                .name(name)
                .keyPrefix(prefix)
                .keySecret(secret)
                .build();
        return apiKeyRepository.save(key);
    }

    @Transactional
    public ApiKey revokeApiKey(Long id) {
        ApiKey key = apiKeyRepository.findById(id).orElseThrow();
        key.setStatus(ApiKey.Status.REVOKED);
        return apiKeyRepository.save(key);
    }

    @Transactional
    public boolean processExternalIngest(String secret, String payload) {
        ApiKey key = apiKeyRepository.findByKeySecretAndStatus(secret, ApiKey.Status.ACTIVE)
                .orElse(null);
        if (key == null) {
            return false;
        }

        key.setLastUsedAt(Instant.now());
        apiKeyRepository.save(key);

        // Broadcast live API traffic to the developer portal
        ApiLogMessage msg = ApiLogMessage.builder()
                .timestamp(Instant.now().toString())
                .apiKeyName(key.getName())
                .method("POST")
                .endpoint("/api/v1/external/ingest")
                .status(200)
                .latencyMs((int)(Math.random() * 45) + 10)
                .payloadSnippet(payload.length() > 50 ? payload.substring(0, 50) + "..." : payload)
                .build();

        messagingTemplate.convertAndSend("/topic/api-logs/" + key.getOrgId(), msg);
        return true;
    }

    @Data
    @Builder
    public static class ApiLogMessage {
        private String timestamp;
        private String apiKeyName;
        private String method;
        private String endpoint;
        private int status;
        private int latencyMs;
        private String payloadSnippet;
    }
}
