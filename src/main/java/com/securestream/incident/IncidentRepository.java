package com.securestream.incident;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface IncidentRepository extends JpaRepository<Incident, Long> {
    List<Incident> findByOrgIdOrderByCreatedAtDesc(Long orgId);
    List<Incident> findByOrgIdAndStatusInOrderByCreatedAtDesc(Long orgId, List<Incident.Status> statuses);
    long countByOrgIdAndStatus(Long orgId, Incident.Status status);
}
