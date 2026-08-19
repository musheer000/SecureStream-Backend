package com.securestream.threat;

import com.lowagie.text.Document;
import com.lowagie.text.Element;
import com.lowagie.text.Font;
import com.lowagie.text.FontFactory;
import com.lowagie.text.Paragraph;
import com.lowagie.text.pdf.PdfWriter;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import jakarta.servlet.http.HttpServletResponse;
import java.awt.Color;

@RestController
@RequestMapping("/api/v1/external/docs")
public class DocController {

    @GetMapping("/architecture.pdf")
    public void generateArchitecturePdf(HttpServletResponse response) {
        response.setContentType("application/pdf");
        response.setHeader("Content-Disposition", "inline; filename=SecureStream_Architecture.pdf");

        try {
            Document document = new Document();
            PdfWriter.getInstance(document, response.getOutputStream());
            document.open();

            Font titleFont = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 22, new Color(15, 23, 42));
            Font headerFont = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 16, new Color(14, 165, 233));
            Font normalFont = FontFactory.getFont(FontFactory.HELVETICA, 12, new Color(51, 65, 85));

            document.add(new Paragraph("SecureStream - Architecture & Technical Overview", titleFont));
            
            document.add(new Paragraph("\n1. What is SecureStream?", headerFont));
            document.add(new Paragraph("SecureStream is a full-stack SIEM (Security Information and Event Management) and Threat Intelligence platform. In modern enterprise environments, infrastructure generates thousands of security logs per minute. SecureStream acts as the centralized 'Brain' that ingests these logs, scores their threat level using an AI-driven algorithm, and provides a real-time interactive dashboard for security analysts.", normalFont));

            document.add(new Paragraph("\n2. What is Inside the Project? (Core Modules)", headerFont));
            document.add(new Paragraph(" Backend (Spring Boot): Security & Auth Layer (JWT, RBAC), ARIA Engine (Risk Scoring), WebSocket Broker (STOMP), Audit Logger, and PDF Report Generator.", normalFont));
            document.add(new Paragraph(" Frontend (React): Live Dashboard & Geo-Map, War Room (Kanban Incident Response), User Management, and a custom Light/Dark Theme Engine.", normalFont));

            document.add(new Paragraph("\n3. The Flow of Execution (How it Works)", headerFont));
            document.add(new Paragraph(" 1. Ingestion: An external system detects activity and sends a JSON payload to the REST API via X-API-Key.", normalFont));
            document.add(new Paragraph(" 2. Processing: The ARIA Engine intercepts the event, checks historical data, and assigns a risk score.", normalFont));
            document.add(new Paragraph(" 3. Broadcast: The backend routes the processed threat through the STOMP WebSocket broker.", normalFont));
            document.add(new Paragraph(" 4. UI Updates: The React frontend receives the message and instantly updates the Dashboard without a page refresh.", normalFont));
            document.add(new Paragraph(" 5. Human Response: A Security Analyst converts the threat into a ticket in the War Room and executes mitigation playbooks.", normalFont));
            document.add(new Paragraph(" 6. Auditing & Reporting: The system logs the actions and generates a daily PDF executive report.", normalFont));

            document.add(new Paragraph("\n4. The Main Algorithm: ARIA Engine", headerFont));
            document.add(new Paragraph("ARIA (AI Risk Intelligence Algorithm) calculates a score (0-100) based on:\n", normalFont));
            document.add(new Paragraph(" - Base Severity Weight: Critical threats get massive multipliers.", normalFont));
            document.add(new Paragraph(" - Historical Reputation (Velocity): If an IP attacks multiple times in 24h, the score scales exponentially.", normalFont));
            document.add(new Paragraph(" - Coordinated Attack Detection: If an IP targets multiple endpoints simultaneously, a multiplier is applied.", normalFont));
            document.add(new Paragraph("If the final score > 85, the IP is automatically BLACKLISTED.", normalFont));

            document.add(new Paragraph("\n5. How it Helps (Business Value)", headerFont));
            document.add(new Paragraph(" - Reduces Response Time (MTTR) by pushing data via WebSockets.", normalFont));
            document.add(new Paragraph(" - Automates Triage by filtering out 'noise' and highlighting critical threats.", normalFont));
            document.add(new Paragraph(" - Ensures Compliance via automated PDF generation and immutable Audit Logs for SOC2 and NIST.", normalFont));

            document.close();
        } catch (Exception e) {
            e.printStackTrace();
        }
    }
}
