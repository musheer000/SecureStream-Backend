package com.securestream.threat;

import com.securestream.user.User;
import com.securestream.user.UserRepository;
import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.Resource;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.web.bind.annotation.*;
import java.io.File;
import java.util.List;

@RestController
@RequestMapping("/api/v1/reports")
public class ReportController {

    private final ReportService reportService;
    private final UserRepository userRepository;
    private final ReportRepository reportRepository;
    private final AuditLogService auditLogService;

    public ReportController(ReportService reportService, UserRepository userRepository, ReportRepository reportRepository, AuditLogService auditLogService) {
        this.reportService = reportService;
        this.userRepository = userRepository;
        this.reportRepository = reportRepository;
        this.auditLogService = auditLogService;
    }

    private User getCurrentUser() {
        UserDetails userDetails = (UserDetails) SecurityContextHolder.getContext().getAuthentication().getPrincipal();
        return userRepository.findByUsername(userDetails.getUsername()).orElseThrow();
    }

    @PostMapping("/generate")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<Report> generateReport() {
        User user = getCurrentUser();
        Long orgId = 1L;
        Report report = reportService.generateReportForOrg(orgId, user.getId());
        auditLogService.log(orgId, user.getUsername(), "GENERATE_REPORT", "Report", report.getId(),
                "Threat intelligence report generated for period: " + report.getPeriodStart() + " to " + report.getPeriodEnd());
        return ResponseEntity.ok(report);
    }

    @GetMapping
    @PreAuthorize("hasAnyRole('ADMIN','ANALYST')")
    public ResponseEntity<List<Report>> getReports() {
        return ResponseEntity.ok(reportService.getReports(1L));
    }

    @GetMapping("/{id}/download")
    @PreAuthorize("hasAnyRole('ADMIN','ANALYST')")
    public ResponseEntity<Resource> downloadReport(@PathVariable Long id) {
        Report report = reportRepository.findById(id).orElseThrow();
        File file = new File(report.getFilePath());
        if (!file.exists()) {
            return ResponseEntity.notFound().build();
        }
        Resource resource = new FileSystemResource(file);
        return ResponseEntity.ok()
                .contentType(MediaType.APPLICATION_PDF)
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + file.getName() + "\"")
                .body(resource);
    }
}
