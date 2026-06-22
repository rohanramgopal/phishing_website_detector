package com.phishing.dashboard.controller;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.phishing.dashboard.model.AnalysisResult;
import com.phishing.dashboard.model.EmailAnalysis;
import com.phishing.dashboard.model.EmailRequest;
import com.phishing.dashboard.model.UrlDetail;
import com.phishing.dashboard.repository.EmailAnalysisRepository;
import com.phishing.dashboard.service.PhishingAnalyzerService;
import jakarta.annotation.PostConstruct;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.*;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

@RestController
@RequestMapping("/api/phishing")
@CrossOrigin(origins = "*")
public class PhishingDetectionController {
    
    @Autowired
    private PhishingAnalyzerService analyzerService;

    @Autowired
    private EmailAnalysisRepository repository;

    private final ObjectMapper mapper = new ObjectMapper();
    
    @PostMapping("/analyze")
    public AnalysisResult analyze(@RequestBody EmailRequest request) {
        try {
            if (request == null || request.getContent() == null || request.getContent().trim().isEmpty()) {
                return new AnalysisResult(0, "ERROR", "Please provide email content", false);
            }

            AnalysisResult result = analyzerService.analyze(request.getContent());
            
            // Save to database
            String urlsJson = mapper.writeValueAsString(result.getDetectedUrls());
            String username = (request.getUsername() != null && !request.getUsername().trim().isEmpty()) 
                ? request.getUsername() : "anonymous";
                
            EmailAnalysis analysis = new EmailAnalysis(
                username,
                request.getContent(),
                result.getScore(),
                result.getRiskLevel(),
                result.getCategory(),
                result.getExplanation(),
                result.isSafe(),
                LocalDateTime.now(),
                urlsJson
            );
            
            repository.save(analysis);
            return result;

        } catch (Exception e) {
            e.printStackTrace();
            return new AnalysisResult(0, "ERROR", "Server error during analysis", false);
        }
    }

    @GetMapping("/history")
    public List<EmailAnalysis> getHistory(
            @RequestParam(required = false, defaultValue = "date") String sortBy,
            @RequestParam(required = false, defaultValue = "desc") String order,
            @RequestParam(required = false) String username
    ) {
        List<EmailAnalysis> list;
        if (username != null && !username.trim().isEmpty() && !username.equals("undefined") && !username.equals("anonymous")) {
            list = repository.findByUsernameOrderByTimestampDesc(username);
        } else {
            list = repository.findAll();
        }
        
        list.sort((a, b) -> {
            int comparison;
            if ("score".equalsIgnoreCase(sortBy)) {
                comparison = Integer.compare(a.getScore(), b.getScore());
            } else { // default: date / timestamp
                comparison = a.getTimestamp().compareTo(b.getTimestamp());
            }
            return "desc".equalsIgnoreCase(order) ? -comparison : comparison;
        });
        
        return list;
    }

    @PostMapping("/history/clear")
    public String clearHistory() {
        repository.deleteAll();
        return "{\"message\":\"History cleared\"}";
    }
    
    @GetMapping("/health")
    public String healthCheck() {
        return "{\"status\":\"healthy\",\"service\":\"Phishing Detection v1.0\",\"timestamp\":\"" + 
               java.time.LocalDateTime.now() + "\"}";
    }

    @PostConstruct
    public void seedMockData() {
        if (repository.count() > 0) {
            return; // Already seeded or has data
        }

        List<EmailAnalysis> mockData = new ArrayList<>();
        
        // 1. Personal Email - Safe
        String content1 = "Hi Dad, hope you are doing well! Are we still on for Sunday dinner? Let me know if you need me to bring anything. Regards, Rohan";
        AnalysisResult r1 = analyzerService.analyze(content1);
        mockData.add(createMock(content1, r1, "rohan", LocalDateTime.now().minusDays(5)));

        // 2. Promotional Email - Low Risk
        String content2 = "Get 50% off all tech accessories this weekend only! Use promo code TECH50 at check out. Shop online at https://shopmart-deals.com/summer-sale. Best prices guaranteed!";
        AnalysisResult r2 = analyzerService.analyze(content2);
        mockData.add(createMock(content2, r2, "rohan", LocalDateTime.now().minusDays(4)));

        // 3. Social Notification - Low/Safe
        String content3 = "Hi Rohan, you have a new message on LinkedIn from Sarah Connor: 'Hi Rohan, I saw your profile and would love to connect to discuss potential collaboration opportunities.' Click here to view: https://linkedin.com/in/sarah-connor";
        AnalysisResult r3 = analyzerService.analyze(content3);
        mockData.add(createMock(content3, r3, "rohan", LocalDateTime.now().minusDays(3)));

        // 4. Updates / Bank Notification - Medium Risk
        String content4 = "Dear Customer, we detected an unusual login attempt on your online banking dashboard from a new device. Please verify your identity immediately to prevent account suspension. Check details at http://my-secure-bank-login.net/auth";
        AnalysisResult r4 = analyzerService.analyze(content4);
        mockData.add(createMock(content4, r4, "rohan", LocalDateTime.now().minusDays(2)));

        // 5. PayPal Spoofing - High Risk
        String content5 = "URGENT PayPal Alert: Your account security has been compromised! We detected unauthorized login attempts from a dynamic IP. To restore full access, verify your billing info at http://paypa1-security-verify.com/login. Your account will be locked in 12 hours.";
        AnalysisResult r5 = analyzerService.analyze(content5);
        mockData.add(createMock(content5, r5, "rohan", LocalDateTime.now().minusDays(1)));

        // 6. Critical Ransomware - Critical Risk
        String content6 = "ALERT: Immediate action required. Your invoice statement is ready. Download invoice.pdf.exe to confirm payment. Visit http://bit.ly/fake-invoice-billing to verify details or your services will be suspended.";
        AnalysisResult r6 = analyzerService.analyze(content6);
        mockData.add(createMock(content6, r6, "rohan", LocalDateTime.now().minusMinutes(30)));

        repository.saveAll(mockData);
        System.out.println("🌱 Database successfully seeded with 6 mock email scans!");
    }

    private EmailAnalysis createMock(String content, AnalysisResult result, String username, LocalDateTime timestamp) {
        try {
            String urlsJson = mapper.writeValueAsString(result.getDetectedUrls());
            return new EmailAnalysis(
                username,
                content,
                result.getScore(),
                result.getRiskLevel(),
                result.getCategory(),
                result.getExplanation(),
                result.isSafe(),
                timestamp,
                urlsJson
            );
        } catch (Exception e) {
            throw new RuntimeException("Error seeding mock data", e);
        }
    }
}