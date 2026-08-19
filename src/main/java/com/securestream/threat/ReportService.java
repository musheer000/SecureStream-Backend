package com.securestream.threat;

import com.lowagie.text.Document;
import com.lowagie.text.Element;
import com.lowagie.text.Font;
import com.lowagie.text.FontFactory;
import com.lowagie.text.Paragraph;
import com.lowagie.text.Phrase;
import com.lowagie.text.pdf.PdfPCell;
import com.lowagie.text.pdf.PdfPTable;
import com.lowagie.text.pdf.PdfWriter;
import com.securestream.organization.Organization;
import com.securestream.organization.OrganizationRepository;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.awt.Color;
import java.io.File;
import java.io.FileOutputStream;
import java.time.Instant;
import java.time.LocalDate;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.UUID;

@Service
public class ReportService {

    private final ReportRepository reportRepository;
    private final OrganizationRepository organizationRepository;
    private final ThreatEventRepository threatEventRepository;

    public ReportService(ReportRepository reportRepository, OrganizationRepository organizationRepository, ThreatEventRepository threatEventRepository) {
        this.reportRepository = reportRepository;
        this.organizationRepository = organizationRepository;
        this.threatEventRepository = threatEventRepository;
    }

    // Runs every day at midnight (or can be triggered manually)
    @Scheduled(cron = "0 0 0 * * ?")
    public void generateDailyReports() {
        List<Organization> orgs = organizationRepository.findAll();
        for (Organization org : orgs) {
            generateReportForOrg(org.getId(), null);
        }
    }

    @Transactional
    public Report generateReportForOrg(Long orgId, Long requesterId) {
        Organization org = organizationRepository.findById(orgId).orElseThrow();
        
        List<ThreatEvent> orgThreats = threatEventRepository.findAll().stream()
                .filter(t -> t.getOrganization().getId().equals(orgId))
                .toList();
        
        int total = orgThreats.size();
        int critical = (int) orgThreats.stream().filter(t -> t.getSeverity() == ThreatEvent.Severity.CRITICAL).count();
        int high = (int) orgThreats.stream().filter(t -> t.getSeverity() == ThreatEvent.Severity.HIGH).count();

        Report report = Report.builder()
                .orgId(orgId)
                .title("Daily Threat Summary - " + LocalDate.now())
                .periodStart(LocalDate.now().minusDays(1))
                .periodEnd(LocalDate.now())
                .totalThreats(total)
                .criticalThreats(critical)
                .highThreats(high)
                .status(ReportStatus.GENERATING)
                .createdBy(requesterId)
                .build();
        
        report = reportRepository.save(report);
        
        // Generate PDF asynchronously
        generatePdfAsync(report, org);
        
        return report;
    }

    private void generatePdfAsync(Report report, Organization org) {
        new Thread(() -> {
            try {
                // Ensure reports directory exists
                File dir = new File("reports");
                if (!dir.exists()) dir.mkdirs();

                String filename = "reports/" + org.getSlug() + "-" + UUID.randomUUID() + ".pdf";
                
                Document document = new Document();
                PdfWriter.getInstance(document, new FileOutputStream(filename));
                document.open();
                
                // Fonts
                Font titleFont = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 22, new Color(15, 23, 42)); // Dark blue-gray
                Font subtitleFont = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 14, new Color(6, 182, 212)); // Cyan
                Font headerFont = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 12, Color.WHITE);
                Font cellFont = FontFactory.getFont(FontFactory.HELVETICA, 12, new Color(71, 85, 105)); // Slate
                Font normalFont = FontFactory.getFont(FontFactory.HELVETICA, 11, new Color(15, 23, 42));
                
                // Title
                Paragraph title = new Paragraph("SECURESTREAM", subtitleFont);
                title.setAlignment(Element.ALIGN_CENTER);
                document.add(title);
                
                Paragraph mainTitle = new Paragraph("Threat Intelligence Report", titleFont);
                mainTitle.setAlignment(Element.ALIGN_CENTER);
                mainTitle.setSpacingAfter(20);
                document.add(mainTitle);
                
                // Info Table
                PdfPTable infoTable = new PdfPTable(2);
                infoTable.setWidthPercentage(100);
                infoTable.setSpacingAfter(30);
                
                PdfPCell cell = new PdfPCell(new Phrase("Organization Details", headerFont));
                cell.setBackgroundColor(new Color(15, 23, 42)); // #0f172a
                cell.setPadding(8);
                cell.setColspan(2);
                cell.setHorizontalAlignment(Element.ALIGN_CENTER);
                infoTable.addCell(cell);
                
                infoTable.addCell(new PdfPCell(new Phrase("Name:", cellFont)));
                infoTable.addCell(new PdfPCell(new Phrase(org.getName(), normalFont)));
                infoTable.addCell(new PdfPCell(new Phrase("Reporting Period:", cellFont)));
                infoTable.addCell(new PdfPCell(new Phrase(report.getPeriodStart() + " to " + report.getPeriodEnd(), normalFont)));
                infoTable.addCell(new PdfPCell(new Phrase("Generated On:", cellFont)));
                infoTable.addCell(new PdfPCell(new Phrase(Instant.now().toString(), normalFont)));
                
                document.add(infoTable);
                
                // Fetch stats
                long totalThreats = threatEventRepository.findAll().stream()
                        .filter(t -> t.getOrganization().getId().equals(org.getId()))
                        .count();
                long criticalThreats = threatEventRepository.findAll().stream()
                        .filter(t -> t.getOrganization().getId().equals(org.getId()) && t.getSeverity() == ThreatEvent.Severity.CRITICAL)
                        .count();
                long highThreats = threatEventRepository.findAll().stream()
                        .filter(t -> t.getOrganization().getId().equals(org.getId()) && t.getSeverity() == ThreatEvent.Severity.HIGH)
                        .count();
                
                // Stats Table
                PdfPTable statsTable = new PdfPTable(3);
                statsTable.setWidthPercentage(100);
                statsTable.setSpacingAfter(30);
                
                PdfPCell statsHeader = new PdfPCell(new Phrase("Threat Summary", headerFont));
                statsHeader.setBackgroundColor(new Color(14, 165, 233)); // #0ea5e9
                statsHeader.setPadding(8);
                statsHeader.setColspan(3);
                statsHeader.setHorizontalAlignment(Element.ALIGN_CENTER);
                statsTable.addCell(statsHeader);
                
                PdfPCell totalCell = new PdfPCell(new Phrase("Total Threats\n" + totalThreats, FontFactory.getFont(FontFactory.HELVETICA_BOLD, 14, new Color(14, 165, 233))));
                totalCell.setHorizontalAlignment(Element.ALIGN_CENTER);
                totalCell.setPadding(15);
                statsTable.addCell(totalCell);
                
                PdfPCell highCell = new PdfPCell(new Phrase("High Severity\n" + highThreats, FontFactory.getFont(FontFactory.HELVETICA_BOLD, 14, new Color(245, 158, 11)))); // Amber
                highCell.setHorizontalAlignment(Element.ALIGN_CENTER);
                highCell.setPadding(15);
                statsTable.addCell(highCell);
                
                PdfPCell criticalCell = new PdfPCell(new Phrase("Critical Severity\n" + criticalThreats, FontFactory.getFont(FontFactory.HELVETICA_BOLD, 14, new Color(239, 68, 68)))); // Red
                criticalCell.setHorizontalAlignment(Element.ALIGN_CENTER);
                criticalCell.setPadding(15);
                statsTable.addCell(criticalCell);
                
                document.add(statsTable);
                
                Paragraph footer = new Paragraph("Status: Active Monitoring. System operates normally.", cellFont);
                footer.setAlignment(Element.ALIGN_CENTER);
                document.add(footer);
                
                document.close();
                
                // Update DB
                report.setFilePath(filename);
                report.setStatus(ReportStatus.DONE);
                reportRepository.save(report);
                
            } catch (Exception e) {
                report.setStatus(ReportStatus.FAILED);
                reportRepository.save(report);
                e.printStackTrace();
            }
        }).start();
    }
    
    public List<Report> getReports(Long orgId) {
        return reportRepository.findByOrgId(orgId);
    }
}
