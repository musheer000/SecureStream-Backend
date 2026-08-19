package com.securestream.integration;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface ApiKeyRepository extends JpaRepository<ApiKey, Long> {
    List<ApiKey> findByOrgIdOrderByCreatedAtDesc(Long orgId);
    Optional<ApiKey> findByKeySecretAndStatus(String keySecret, ApiKey.Status status);
}
