package com.securestream.notification;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Repository
public interface NotificationRepository extends JpaRepository<Notification, Long> {

    List<Notification> findByOrgIdOrderByCreatedAtDesc(Long orgId);

    List<Notification> findTop50ByOrgIdOrderByCreatedAtDesc(Long orgId);

    long countByOrgIdAndReadFalse(Long orgId);

    @Modifying
    @Transactional
    @Query("UPDATE Notification n SET n.read = true WHERE n.orgId = :orgId")
    void markAllReadByOrgId(Long orgId);

    @Modifying
    @Transactional
    @Query("UPDATE Notification n SET n.read = true WHERE n.id = :id")
    void markReadById(Long id);
}
