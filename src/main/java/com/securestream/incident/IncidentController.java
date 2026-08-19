package com.securestream.incident;

import lombok.Data;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/v1/incidents")
@RequiredArgsConstructor
public class IncidentController {

    private final IncidentService incidentService;

    @GetMapping("/org/{orgId}")
    @PreAuthorize("hasAnyRole('ADMIN', 'ANALYST')")
    public ResponseEntity<List<Incident>> getIncidents(@PathVariable Long orgId) {
        return ResponseEntity.ok(incidentService.getIncidents(orgId));
    }

    @PostMapping("/org/{orgId}")
    @PreAuthorize("hasAnyRole('ADMIN', 'ANALYST')")
    public ResponseEntity<Incident> createIncident(
            @PathVariable Long orgId,
            @RequestBody CreateIncidentRequest req) {
        return ResponseEntity.ok(incidentService.createIncident(
                orgId, req.getTitle(), req.getDescription(), req.getSeverity(), req.getThreatEventId()));
    }

    @PatchMapping("/{id}/status")
    @PreAuthorize("hasAnyRole('ADMIN', 'ANALYST')")
    public ResponseEntity<Incident> updateStatus(
            @PathVariable Long id,
            @RequestBody UpdateStatusRequest req,
            Authentication auth) {
        return ResponseEntity.ok(incidentService.updateStatus(id, req.getStatus(), auth.getName()));
    }

    @PatchMapping("/{id}/assign")
    @PreAuthorize("hasAnyRole('ADMIN', 'ANALYST')")
    public ResponseEntity<Incident> assignUser(
            @PathVariable Long id,
            @RequestBody AssignRequest req,
            Authentication auth) {
        return ResponseEntity.ok(incidentService.assignUser(id, req.getAssignee(), auth.getName()));
    }

    @PostMapping("/{id}/notes")
    @PreAuthorize("hasAnyRole('ADMIN', 'ANALYST')")
    public ResponseEntity<Incident> addNote(
            @PathVariable Long id,
            @RequestBody AddNoteRequest req,
            Authentication auth) {
        return ResponseEntity.ok(incidentService.addNote(id, auth.getName(), req.getContent()));
    }

    // DTOs
    @Data static class CreateIncidentRequest {
        private String title;
        private String description;
        private Incident.Severity severity;
        private Long threatEventId;
    }
    @Data static class UpdateStatusRequest {
        private Incident.Status status;
    }
    @Data static class AssignRequest {
        private String assignee;
    }
    @Data static class AddNoteRequest {
        private String content;
    }
}
