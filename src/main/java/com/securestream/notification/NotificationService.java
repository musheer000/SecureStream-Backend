package com.securestream.notification;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.messaging.simp.SimpMessagingTemplate;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
@Slf4j
public class NotificationService {

    private final NotificationRepository notificationRepository;
    private final SimpMessagingTemplate messagingTemplate;

    /**
     * Create and broadcast a notification to all subscribers of an org.
     */
    public Notification createAndBroadcast(Long orgId, String type, String title, String message, String metadata) {
        Notification notification = Notification.builder()
                .orgId(orgId)
                .type(type)
                .title(title)
                .message(message)
                .metadata(metadata)
                .read(false)
                .build();

        Notification saved = notificationRepository.save(notification);

        try {
            messagingTemplate.convertAndSend("/topic/notifications/" + orgId, saved);
            log.debug("Broadcasted notification [{}] to org {}", type, orgId);
        } catch (Exception e) {
            log.error("Failed to broadcast notification", e);
        }

        return saved;
    }

    public void markRead(Long id) {
        notificationRepository.markReadById(id);
    }

    public void markAllRead(Long orgId) {
        notificationRepository.markAllReadByOrgId(orgId);
    }
}
