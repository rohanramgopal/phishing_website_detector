package com.phishing.dashboard.model;

import jakarta.persistence.*;
import java.time.LocalDateTime;

@Entity
@Table(name = "email_analyses")
public class EmailAnalysis {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    private String username;

    @Column(columnDefinition = "TEXT")
    private String content;

    private int score;
    private String riskLevel;
    private String category;

    @Column(columnDefinition = "TEXT")
    private String explanation;

    private boolean isSafe;
    private LocalDateTime timestamp;

    @Column(columnDefinition = "TEXT")
    private String detectedUrlsJson;

    public EmailAnalysis() {}

    public EmailAnalysis(String username, String content, int score, String riskLevel, String category, String explanation, boolean isSafe, LocalDateTime timestamp, String detectedUrlsJson) {
        this.username = username;
        this.content = content;
        this.score = score;
        this.riskLevel = riskLevel;
        this.category = category;
        this.explanation = explanation;
        this.isSafe = isSafe;
        this.timestamp = timestamp;
        this.detectedUrlsJson = detectedUrlsJson;
    }

    public Long getId() {
        return id;
    }

    public void setId(Long id) {
        this.id = id;
    }

    public String getUsername() {
        return username;
    }

    public void setUsername(String username) {
        this.username = username;
    }

    public String getContent() {
        return content;
    }

    public void setContent(String content) {
        this.content = content;
    }

    public int getScore() {
        return score;
    }

    public void setScore(int score) {
        this.score = score;
    }

    public String getRiskLevel() {
        return riskLevel;
    }

    public void setRiskLevel(String riskLevel) {
        this.riskLevel = riskLevel;
    }

    public String getCategory() {
        return category;
    }

    public void setCategory(String category) {
        this.category = category;
    }

    public String getExplanation() {
        return explanation;
    }

    public void setExplanation(String explanation) {
        this.explanation = explanation;
    }

    public boolean isSafe() {
        return isSafe;
    }

    public void setSafe(boolean safe) {
        isSafe = safe;
    }

    public LocalDateTime getTimestamp() {
        return timestamp;
    }

    public void setTimestamp(LocalDateTime timestamp) {
        this.timestamp = timestamp;
    }

    public String getDetectedUrlsJson() {
        return detectedUrlsJson;
    }

    public void setDetectedUrlsJson(String detectedUrlsJson) {
        this.detectedUrlsJson = detectedUrlsJson;
    }
}
