package com.securestream.behavior;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.List;

@Repository
public interface LoginActivityRepository extends JpaRepository<LoginActivity, Long> {

    List<LoginActivity> findTop100ByOrgIdOrderByLoggedAtDesc(Long orgId);

    long countByUsernameAndSuccessFalseAndLoggedAtAfter(String username, Instant since);

    long countByUsernameAndSuccessTrueAndLoggedAtAfter(String username, Instant since);

    long countByOrgIdAndOffHoursTrueAndLoggedAtAfter(Long orgId, Instant since);

    @Query("SELECT l.hourOfDay, COUNT(l) FROM LoginActivity l " +
           "WHERE l.orgId = :orgId AND l.loggedAt > :since GROUP BY l.hourOfDay ORDER BY l.hourOfDay")
    List<Object[]> getHourlyLoginCounts(Long orgId, Instant since);

    @Query("SELECT l.username, COUNT(l), SUM(CASE WHEN l.success = false THEN 1 ELSE 0 END), " +
           "SUM(CASE WHEN l.offHours = true THEN 1 ELSE 0 END) " +
           "FROM LoginActivity l WHERE l.orgId = :orgId AND l.loggedAt > :since " +
           "GROUP BY l.username ORDER BY COUNT(l) DESC")
    List<Object[]> getUserActivitySummary(Long orgId, Instant since);
}
