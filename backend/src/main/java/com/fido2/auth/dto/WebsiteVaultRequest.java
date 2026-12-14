package com.fido2.auth.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public class WebsiteVaultRequest {

    @NotBlank(message = "Website name is required")
    @Size(min = 1, max = 150, message = "Website name must be between 1 and 150 characters")
    private String websiteName;

    @NotBlank(message = "Website URL is required")
    @Size(min = 4, max = 500, message = "Website URL must not exceed 500 characters")
    private String websiteUrl;

    @Size(max = 255, message = "Allowed domain must not exceed 255 characters")
    private String allowedDomain;

    @NotBlank(message = "Email or username is required")
    @Size(min = 2, max = 255, message = "Email or username must be between 2 and 255 characters")
    private String email;

    @NotBlank(message = "Category is required")
    @Size(max = 60, message = "Category must not exceed 60 characters")
    private String category;

    @Size(max = 60, message = "Passkey status must not exceed 60 characters")
    private String passkeyStatus;

    @Size(max = 500, message = "Official passkey settings URL must not exceed 500 characters")
    private String securitySettingsUrl;

    public WebsiteVaultRequest() {
    }

    public WebsiteVaultRequest(
            String websiteName,
            String websiteUrl,
            String email,
            String category,
            String passkeyStatus) {
        this(websiteName, websiteUrl, null, email, category, passkeyStatus, null);
    }

    public WebsiteVaultRequest(
            String websiteName,
            String websiteUrl,
            String allowedDomain,
            String email,
            String category,
            String passkeyStatus,
            String securitySettingsUrl) {
        this.websiteName = websiteName;
        this.websiteUrl = websiteUrl;
        this.allowedDomain = allowedDomain;
        this.email = email;
        this.category = category;
        this.passkeyStatus = passkeyStatus;
        this.securitySettingsUrl = securitySettingsUrl;
    }

    public String getWebsiteName() {
        return websiteName;
    }

    public void setWebsiteName(String websiteName) {
        this.websiteName = websiteName;
    }

    public String getWebsiteUrl() {
        return websiteUrl;
    }

    public void setWebsiteUrl(String websiteUrl) {
        this.websiteUrl = websiteUrl;
    }

    public String getAllowedDomain() {
        return allowedDomain;
    }

    public void setAllowedDomain(String allowedDomain) {
        this.allowedDomain = allowedDomain;
    }

    public String getEmail() {
        return email;
    }

    public void setEmail(String email) {
        this.email = email;
    }

    public String getCategory() {
        return category;
    }

    public void setCategory(String category) {
        this.category = category;
    }

    public String getPasskeyStatus() {
        return passkeyStatus;
    }

    public void setPasskeyStatus(String passkeyStatus) {
        this.passkeyStatus = passkeyStatus;
    }

    public String getSecuritySettingsUrl() {
        return securitySettingsUrl;
    }

    public void setSecuritySettingsUrl(String securitySettingsUrl) {
        this.securitySettingsUrl = securitySettingsUrl;
    }
}
