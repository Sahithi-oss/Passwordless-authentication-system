package com.fido2.auth.entity;

import jakarta.persistence.*;
import java.time.Instant;
import java.util.UUID;

/**
 * JPA Entity representing an external website account entry in the user's Website Vault.
 *
 * Security Note:
 * - Stores account organization metadata only (website name, URL, allowed domain,
 *   username/email, category, official passkey settings link, and user-reported status).
 * - Never stores external website passwords, private keys, or passkey secrets.
 */
@Entity
@Table(name = "website_vault", indexes = {
        @Index(name = "idx_website_vault_user_id", columnList = "user_id"),
        @Index(name = "idx_website_vault_status", columnList = "user_id, passkey_status"),
        @Index(name = "idx_website_vault_domain", columnList = "user_id, allowed_domain")
})
public class WebsiteVaultEntry {

    @Id
    @Column(name = "id", nullable = false, updatable = false)
    private UUID id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "user_id", nullable = false)
    private User user;

    @Column(name = "website_name", nullable = false, length = 150)
    private String websiteName;

    @Column(name = "website_url", nullable = false, length = 500)
    private String websiteUrl;

    @Column(name = "allowed_domain", length = 255)
    private String allowedDomain;

    @Column(name = "email", nullable = false, length = 255)
    private String email;

    @Column(name = "category", nullable = false, length = 60)
    private String category;

    @Column(name = "passkey_status", nullable = false, length = 60)
    private String passkeyStatus;

    @Column(name = "security_settings_url", length = 500)
    private String securitySettingsUrl;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    public WebsiteVaultEntry() {
    }

    @PrePersist
    public void prePersist() {
        Instant now = Instant.now();
        if (this.id == null) {
            this.id = UUID.randomUUID();
        }
        if (this.createdAt == null) {
            this.createdAt = now;
        }
        if (this.updatedAt == null) {
            this.updatedAt = now;
        }
    }

    @PreUpdate
    public void preUpdate() {
        this.updatedAt = Instant.now();
    }

    public UUID getId() {
        return id;
    }

    public void setId(UUID id) {
        this.id = id;
    }

    public User getUser() {
        return user;
    }

    public void setUser(User user) {
        this.user = user;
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

    public Instant getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(Instant createdAt) {
        this.createdAt = createdAt;
    }

    public Instant getUpdatedAt() {
        return updatedAt;
    }

    public void setUpdatedAt(Instant updatedAt) {
        this.updatedAt = updatedAt;
    }
}
