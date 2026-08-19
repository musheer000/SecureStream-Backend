package com.securestream.intelligence;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface IpReputationRepository extends JpaRepository<IpReputation, Long> {

    Optional<IpReputation> findByIpAddress(String ipAddress);

    /** Top 10 highest-scoring IPs that are NOT yet blacklisted (suspects). */
    List<IpReputation> findTop10ByBlacklistedFalseOrderByReputationScoreDesc();

    /** All blacklisted IPs, most recently flagged first. */
    List<IpReputation> findByBlacklistedTrueOrderByLastSeenDesc();

    /** IPs that triggered events in the last N minutes (for coordinated attack detection). */
    @Query("SELECT r FROM IpReputation r WHERE r.reputationScore >= :minScore ORDER BY r.reputationScore DESC")
    List<IpReputation> findByReputationScoreGreaterThanEqualOrderByReputationScoreDesc(double minScore);

    long countByBlacklistedTrue();
}
