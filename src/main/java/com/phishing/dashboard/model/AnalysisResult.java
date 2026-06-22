package com.phishing.dashboard.model;

import java.util.List;

public class AnalysisResult {

    private int score;
    private String riskLevel;
    private String report;
    private boolean isSafe;
    private String category;
    private String explanation;
    private List<UrlDetail> detectedUrls;

    public AnalysisResult() {}

    public AnalysisResult(int score, String riskLevel, String report, boolean isSafe) {
        this.score = score;
        this.riskLevel = riskLevel;
        this.report = report;
        this.isSafe = isSafe;
    }

    public AnalysisResult(int score, String riskLevel, String report, boolean isSafe, 
                          String category, String explanation, List<UrlDetail> detectedUrls) {
        this.score = score;
        this.riskLevel = riskLevel;
        this.report = report;
        this.isSafe = isSafe;
        this.category = category;
        this.explanation = explanation;
        this.detectedUrls = detectedUrls;
    }

    public int getScore() { return score; }
    public void setScore(int score) { this.score = score; }

    public String getRiskLevel() { return riskLevel; }
    public void setRiskLevel(String riskLevel) { this.riskLevel = riskLevel; }

    public String getReport() { return report; }
    public void setReport(String report) { this.report = report; }

    public boolean isSafe() { return isSafe; }
    public void setSafe(boolean safe) { isSafe = safe; }

    public String getCategory() { return category; }
    public void setCategory(String category) { this.category = category; }

    public String getExplanation() { return explanation; }
    public void setExplanation(String explanation) { this.explanation = explanation; }

    public List<UrlDetail> getDetectedUrls() { return detectedUrls; }
    public void setDetectedUrls(List<UrlDetail> detectedUrls) { this.detectedUrls = detectedUrls; }
}