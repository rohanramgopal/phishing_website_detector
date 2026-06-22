package com.phishing.dashboard.service;

import com.phishing.dashboard.model.AnalysisResult;
import com.phishing.dashboard.model.UrlDetail;
import org.springframework.stereotype.Service;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Service
public class PhishingAnalyzerService {

    public AnalysisResult analyze(String emailContent) {
        int score = 0;
        StringBuilder report = new StringBuilder();
        
        String lowerContent = emailContent.toLowerCase();
        
        // RULE 1: Suspicious Sender / Context (25 max)
        boolean hasSuspiciousSender = false;
        String senderReason = "";
        if (lowerContent.contains("paypal") && (lowerContent.contains("security") || lowerContent.contains("support"))) {
            score += 25;
            report.append("⚠️ Suspicious sender (PayPal-like)\n");
            hasSuspiciousSender = true;
            senderReason = "Mimics official PayPal security/support context.";
        } else if (lowerContent.contains("bank") && lowerContent.contains("support")) {
            score += 20;
            report.append("⚠️ Suspicious bank sender\n");
            hasSuspiciousSender = true;
            senderReason = "Generic bank support indicators found in context.";
        }
        
        // RULE 2: URL Links checking and detecting
        List<UrlDetail> urlDetails = checkUrls(emailContent);
        long suspiciousUrlsCount = urlDetails.stream().filter(UrlDetail::isSuspicious).count();
        
        // URL-based scoring
        for (UrlDetail urlDetail : urlDetails) {
            if (urlDetail.isSuspicious()) {
                String reason = urlDetail.getReason().toLowerCase();
                if (reason.contains("insecure")) {
                    score += 15;
                    report.append("🔒 Insecure HTTP detected: ").append(urlDetail.getUrl()).append("\n");
                }
                if (reason.contains("shortener")) {
                    score += 30;
                    report.append("🔗 Suspicious URL shortener: ").append(urlDetail.getUrl()).append("\n");
                }
                if (reason.contains("mimics") || reason.contains("spoof")) {
                    score += 25;
                    report.append("🎭 Brand-spoofing domain: ").append(urlDetail.getUrl()).append("\n");
                }
                if (reason.contains("ip address")) {
                    score += 25;
                    report.append("🌐 IP-based URL detected: ").append(urlDetail.getUrl()).append("\n");
                }
            }
        }

        // RULE 3: Urgent Language (20 max)
        String[] urgentWords = {"urgent", "immediate", "verify now", "suspended", "locked", "action required", "unauthorized"};
        boolean hasUrgent = false;
        String urgentWordFound = "";
        for (String word : urgentWords) {
            if (lowerContent.contains(word)) {
                score += 20;
                report.append("🚨 Panic phrase: '").append(word).append("'\n");
                hasUrgent = true;
                urgentWordFound = word;
                break;
            }
        }
        
        // RULE 4: Dangerous Attachments (25 max)
        String[] dangerousExt = {".exe", ".zip", ".scr", ".bat", ".pif"};
        boolean hasAttachments = false;
        String attachmentExtFound = "";
        for (String ext : dangerousExt) {
            if (lowerContent.contains(ext)) {
                score += 25;
                report.append("📎 Dangerous file: ").append(ext).append("\n");
                hasAttachments = true;
                attachmentExtFound = ext;
                break;
            }
        }
        
        // CAP SCORE AT 100
        score = Math.min(100, score);
        
        // Risk Classification
        String riskLevel;
        if (score >= 90) riskLevel = "CRITICAL";
        else if (score >= 70) riskLevel = "HIGH";
        else if (score >= 50) riskLevel = "MEDIUM";
        else if (score >= 25) riskLevel = "LOW";
        else riskLevel = "SAFE";
        
        boolean isSafe = score < 25;
        
        if (score == 0) {
            report.append("✅ No phishing indicators");
        }
        
        report.append("\n📊 Score: ").append(score).append("/100");
        
        // Category classification
        String category = classifyCategory(emailContent);
        
        // Detailed Explanation
        String explanation = generateExplanation(score, category, urlDetails, hasUrgent, urgentWordFound, hasAttachments, attachmentExtFound, hasSuspiciousSender, senderReason);
        
        return new AnalysisResult(score, riskLevel, report.toString(), isSafe, category, explanation, urlDetails);
    }

    public List<UrlDetail> checkUrls(String content) {
        List<UrlDetail> urlDetails = new ArrayList<>();
        Pattern pattern = Pattern.compile("https?://[a-zA-Z0-9-._~:/?#\\[\\]@!$&'()*+,;=]+", Pattern.CASE_INSENSITIVE);
        Matcher matcher = pattern.matcher(content);
        Set<String> foundUrls = new HashSet<>();
        
        while (matcher.find()) {
            String url = matcher.group();
            if (foundUrls.contains(url)) continue;
            foundUrls.add(url);
            
            boolean isSuspicious = false;
            StringBuilder reason = new StringBuilder();
            
            String lowerUrl = url.toLowerCase();
            if (lowerUrl.startsWith("http://")) {
                isSuspicious = true;
                reason.append("Insecure HTTP protocol. ");
            }
            
            String[] shorteners = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "tiny.cc"};
            for (String shortener : shorteners) {
                if (lowerUrl.contains(shortener)) {
                    isSuspicious = true;
                    reason.append("URL shortener masks real destination. ");
                    break;
                }
            }
            
            String[] spoofKeywords = {"paypa1", "micros0ft", "goog1e", "netflix-verify", "bank-login", "secure-update", "verify-account", "update-security"};
            for (String spoof : spoofKeywords) {
                if (lowerUrl.contains(spoof)) {
                    isSuspicious = true;
                    reason.append("Domain spoofing (mimics standard brands). ");
                    break;
                }
            }
            
            Pattern ipPattern = Pattern.compile("https?://\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}");
            if (ipPattern.matcher(lowerUrl).find()) {
                isSuspicious = true;
                reason.append("Uses raw IP address instead of domain. ");
            }
            
            if (!isSuspicious) {
                reason.append("URL is secure (HTTPS and clean domain).");
            }
            
            urlDetails.add(new UrlDetail(url, isSuspicious, reason.toString().trim()));
        }
        return urlDetails;
    }

    public String classifyCategory(String content) {
        String lowerContent = content.toLowerCase();
        
        String[] promoWords = {"buy", "sale", "discount", "coupon", "promo", "limited time", "shop", "deal", "free gift", "special offer", "marketing", "subscribe", "save money", "best price", "off your next"};
        String[] socialWords = {"friend", "follow", "connect", "request", "facebook", "linkedin", "twitter", "instagram", "tagged", "commented", "liked your", "message from", "social network", "profile photo"};
        String[] updateWords = {"invoice", "receipt", "statement", "transaction", "notification", "alert", "security update", "password reset", "confirm your", "verify your", "shipping status", "order update", "billing", "payment received"};
        String[] personalWords = {"dear", "hi ", "hello ", "hey ", "regards", "thanks", "sincerely", "hope you are well", "talk soon", "our meeting", "quick question"};

        int promoHits = countMatches(lowerContent, promoWords);
        int socialHits = countMatches(lowerContent, socialWords);
        int updateHits = countMatches(lowerContent, updateWords);
        int personalHits = countMatches(lowerContent, personalWords);

        int maxHits = Math.max(Math.max(promoHits, socialHits), Math.max(updateHits, personalHits));
        if (maxHits == 0) {
            return "Personal";
        } else if (maxHits == personalHits) {
            return "Personal";
        } else if (maxHits == updateHits) {
            return "Updates";
        } else if (maxHits == socialHits) {
            return "Social";
        } else {
            return "Promotional";
        }
    }

    private int countMatches(String text, String[] keywords) {
        int count = 0;
        for (String keyword : keywords) {
            int index = 0;
            while ((index = text.indexOf(keyword, index)) != -1) {
                count++;
                index += keyword.length();
            }
        }
        return count;
    }

    private String generateExplanation(int score, String category, List<UrlDetail> urlDetails, 
                                      boolean hasUrgent, String panicWord, 
                                      boolean hasAttachments, String attachmentExt, 
                                      boolean hasSuspiciousSender, String senderReason) {
        if (score == 0) {
            return "This email is classified as Safe. No suspicious sender patterns, panic words, dangerous attachments, or malicious link configurations were detected.";
        }
        
        StringBuilder explanation = new StringBuilder();
        explanation.append("This email is classified as **").append(category).append("** and receives a risk score of **").append(score).append("/100** because of the following triggers:\n\n");
        
        if (hasSuspiciousSender) {
            explanation.append("• **Sender Context Spoofing**: ").append(senderReason).append("\n");
        }
        
        if (hasUrgent) {
            explanation.append("• **High-Pressure Vocabulary**: Demands immediate attention with panic words like '").append(panicWord).append("'. Legitimate organizations rarely demand critical actions under short notice.\n");
        }
        
        if (hasAttachments) {
            explanation.append("• **Unsafe File Format**: Refers to files with extensions like '").append(attachmentExt).append("'. Executables, scripts, and archives are often utilized to deliver malware payload.\n");
        }
        
        long suspiciousUrlCount = urlDetails.stream().filter(UrlDetail::isSuspicious).count();
        if (!urlDetails.isEmpty()) {
            explanation.append("• **Embedded Links Check**: ");
            if (suspiciousUrlCount > 0) {
                explanation.append("Found ").append(urlDetails.size()).append(" link(s), with **").append(suspiciousUrlCount).append("** flagged as highly suspicious. Indicators include insecure HTTP protocols, brand spoofing, or shortened links.\n");
            } else {
                explanation.append("Found ").append(urlDetails.size()).append(" link(s), but all utilize secure HTTPS and clean domains.\n");
            }
        }
        
        explanation.append("\n**Verdict**: ");
        if (score >= 90) {
            explanation.append("⚠️ **CRITICAL RISK** - Extremely high probability of phishing. Do not click links, open attachments, or reply.");
        } else if (score >= 70) {
            explanation.append("⚠️ **HIGH RISK** - Significant phishing triggers. Verify sender through secondary channels before taking action.");
        } else if (score >= 50) {
            explanation.append("⚡ **MEDIUM RISK** - Moderate risk indicators. Exercise standard caution.");
        } else {
            explanation.append("🔍 **LOW RISK** - Safe context, but stay alert for spelling/grammar anomalies.");
        }
        
        return explanation.toString();
    }
}