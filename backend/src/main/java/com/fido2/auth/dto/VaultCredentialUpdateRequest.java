package com.fido2.auth.dto;

import com.fasterxml.jackson.annotation.JsonAnySetter;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fido2.auth.exception.BadRequestException;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.Size;

import java.time.Instant;

/**
 * Strict update request for vault credentials (nickname, lastUsedAt, signCount, encryptedBlob/iv).
 * Rejects unknown fields so plaintext keys or master passwords are never accepted.
 */
@JsonIgnoreProperties(ignoreUnknown = false)
public class VaultCredentialUpdateRequest {

    @Size(max = 150, message = "nickname must not exceed 150 characters")
    private String nickname;

    private Instant lastUsedAt;

    @Min(value = 0, message = "signCount cannot be negative")
    private Long signCount;

    @Size(min = 24, max = 24576, message = "encryptedBlob size is out of bounds")
    private String encryptedBlob;

    @Size(min = 16, max = 32, message = "iv must be a 12-byte Base64URL string")
    private String iv;

    @Size(max = 150, message = "deviceLabel must not exceed 150 characters")
    private String deviceLabel;

    public VaultCredentialUpdateRequest() {
    }

    public String getNickname() { return nickname; }
    public void setNickname(String nickname) { this.nickname = nickname; }

    public Instant getLastUsedAt() { return lastUsedAt; }
    public void setLastUsedAt(Instant lastUsedAt) { this.lastUsedAt = lastUsedAt; }

    public Long getSignCount() { return signCount; }
    public void setSignCount(Long signCount) { this.signCount = signCount; }

    public String getEncryptedBlob() { return encryptedBlob; }
    public void setEncryptedBlob(String encryptedBlob) { this.encryptedBlob = encryptedBlob; }

    public String getIv() { return iv; }
    public void setIv(String iv) { this.iv = iv; }

    public String getDeviceLabel() { return deviceLabel; }
    public void setDeviceLabel(String deviceLabel) { this.deviceLabel = deviceLabel; }

    @JsonAnySetter
    public void rejectUnknownField(String name, Object value) {
        throw new BadRequestException("Unrecognized or prohibited field: " + name);
    }
}
