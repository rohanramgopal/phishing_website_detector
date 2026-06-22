package com.phishing.dashboard.model;

public class UrlDetail {
    private String url;
    private boolean isSuspicious;
    private String reason;

    public UrlDetail() {}

    public UrlDetail(String url, boolean isSuspicious, String reason) {
        this.url = url;
        this.isSuspicious = isSuspicious;
        this.reason = reason;
    }

    public String getUrl() {
        return url;
    }

    public void setUrl(String url) {
        this.url = url;
    }

    public boolean isSuspicious() {
        return isSuspicious;
    }

    public void setSuspicious(boolean suspicious) {
        isSuspicious = suspicious;
    }

    public String getReason() {
        return reason;
    }

    public void setReason(String reason) {
        this.reason = reason;
    }
}
