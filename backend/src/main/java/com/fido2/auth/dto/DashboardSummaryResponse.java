package com.fido2.auth.dto;

public class DashboardSummaryResponse {

    private long totalWebsitesSaved;
    private long totalAegisKeyPasskeysRegistered;
    private long websitesPasskeyEnabled;
    private long websitesNeedingPasskeySetup;
    private long securityEventsCount;

    public DashboardSummaryResponse() {
    }

    public DashboardSummaryResponse(
            long totalWebsitesSaved,
            long totalAegisKeyPasskeysRegistered,
            long websitesPasskeyEnabled,
            long websitesNeedingPasskeySetup,
            long securityEventsCount) {
        this.totalWebsitesSaved = totalWebsitesSaved;
        this.totalAegisKeyPasskeysRegistered = totalAegisKeyPasskeysRegistered;
        this.websitesPasskeyEnabled = websitesPasskeyEnabled;
        this.websitesNeedingPasskeySetup = websitesNeedingPasskeySetup;
        this.securityEventsCount = securityEventsCount;
    }

    public long getTotalWebsitesSaved() {
        return totalWebsitesSaved;
    }

    public void setTotalWebsitesSaved(long totalWebsitesSaved) {
        this.totalWebsitesSaved = totalWebsitesSaved;
    }

    public long getTotalAegisKeyPasskeysRegistered() {
        return totalAegisKeyPasskeysRegistered;
    }

    public void setTotalAegisKeyPasskeysRegistered(long totalAegisKeyPasskeysRegistered) {
        this.totalAegisKeyPasskeysRegistered = totalAegisKeyPasskeysRegistered;
    }

    public long getWebsitesPasskeyEnabled() {
        return websitesPasskeyEnabled;
    }

    public void setWebsitesPasskeyEnabled(long websitesPasskeyEnabled) {
        this.websitesPasskeyEnabled = websitesPasskeyEnabled;
    }

    public long getWebsitesNeedingPasskeySetup() {
        return websitesNeedingPasskeySetup;
    }

    public void setWebsitesNeedingPasskeySetup(long websitesNeedingPasskeySetup) {
        this.websitesNeedingPasskeySetup = websitesNeedingPasskeySetup;
    }

    public long getSecurityEventsCount() {
        return securityEventsCount;
    }

    public void setSecurityEventsCount(long securityEventsCount) {
        this.securityEventsCount = securityEventsCount;
    }
}
