package com.securestream.incident;

import com.securestream.notification.NotificationService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.messaging.simp.SimpMessagingTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Service
@RequiredArgsConstructor
@Slf4j
public class IncidentService {

    private final IncidentRepository incidentRepository;
    private final IncidentNoteRepository incidentNoteRepository;
    private final SimpMessagingTemplate messagingTemplate;
    private final NotificationService notificationService;

    public List<Incident> getIncidents(Long orgId) {
        return incidentRepository.findByOrgIdOrderByCreatedAtDesc(orgId);
    }

    @Transactional
    public Incident createIncident(Long orgId, String title, String description, Incident.Severity severity, Long threatEventId) {
        // Auto-assign playbook based on title/threat type
        String playbook = getPlaybookForThreat(title);

        Incident incident = Incident.builder()
                .orgId(orgId)
                .title(title)
                .description(description)
                .severity(severity)
                .status(Incident.Status.OPEN)
                .threatEventId(threatEventId)
                .playbookActions(playbook)
                .build();

        Incident saved = incidentRepository.save(incident);
        broadcastUpdate(saved);
        
        notificationService.createAndBroadcast(orgId, "CRITICAL_THREAT", 
            "🚨 New Incident Created", 
            "Incident #" + saved.getId() + " - " + title + " has been opened.", 
            "incidentId=" + saved.getId());
            
        return saved;
    }

    @Transactional
    public Incident updateStatus(Long incidentId, Incident.Status newStatus, String username) {
        Incident incident = incidentRepository.findById(incidentId)
                .orElseThrow(() -> new IllegalArgumentException("Incident not found"));
        
        Incident.Status oldStatus = incident.getStatus();
        incident.setStatus(newStatus);
        
        // Auto-log status change
        IncidentNote note = IncidentNote.builder()
                .incidentId(incidentId)
                .author("SYSTEM")
                .content(username + " changed status from " + oldStatus + " to " + newStatus)
                .build();
        incident.getNotes().add(note);
        
        Incident saved = incidentRepository.save(incident);
        broadcastUpdate(saved);
        return saved;
    }

    @Transactional
    public Incident assignUser(Long incidentId, String assignee, String assignedBy) {
        Incident incident = incidentRepository.findById(incidentId)
                .orElseThrow(() -> new IllegalArgumentException("Incident not found"));
        
        incident.setAssignedTo(assignee);
        incident.setStatus(Incident.Status.IN_PROGRESS); // Auto-progress
        
        IncidentNote note = IncidentNote.builder()
                .incidentId(incidentId)
                .author("SYSTEM")
                .content(assignedBy + " assigned incident to " + assignee)
                .build();
        incident.getNotes().add(note);
        
        Incident saved = incidentRepository.save(incident);
        broadcastUpdate(saved);
        return saved;
    }

    @Transactional
    public Incident addNote(Long incidentId, String author, String content) {
        Incident incident = incidentRepository.findById(incidentId)
                .orElseThrow(() -> new IllegalArgumentException("Incident not found"));
        
        IncidentNote note = IncidentNote.builder()
                .incidentId(incidentId)
                .author(author)
                .content(content)
                .build();
                
        incident.getNotes().add(note);
        Incident saved = incidentRepository.save(incident);
        broadcastUpdate(saved);
        return saved;
    }

    private void broadcastUpdate(Incident incident) {
        try {
            messagingTemplate.convertAndSend("/topic/incidents/" + incident.getOrgId(), incident);
        } catch (Exception e) {
            log.error("Failed to broadcast incident update", e);
        }
    }

    private String getPlaybookForThreat(String title) {
        String t = title.toUpperCase();
        if (t.contains("BRUTE") || t.contains("LOGIN")) {
            return "[\"Reset user password\",\"Enable MFA for affected accounts\",\"Block originating IP on WAF\",\"Review VPN logs for impossible travel\"]";
        }
        if (t.contains("PORT SCAN") || t.contains("NMAP")) {
            return "[\"Verify perimeter firewall rules\",\"Check for exposed internal services\",\"Block scanner IP dynamically\",\"Review IDS signatures\"]";
        }
        if (t.contains("SQL INJECTION") || t.contains("SQLI")) {
            return "[\"Review Web Application Firewall (WAF) logs\",\"Identify vulnerable endpoint\",\"Apply virtual patch in WAF\",\"Conduct code review on affected query\"]";
        }
        return "[\"Investigate alert source\",\"Isolate affected asset\",\"Analyze logs for lateral movement\",\"Update security rules\"]";
    }
}
