package com.fido2.auth.dto;

import com.fasterxml.jackson.annotation.JsonAnySetter;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fido2.auth.exception.BadRequestException;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * Strict ciphertext-only request for creating a vault credential.
 * Rejects unknown fields (such as privateKeyJwk, privateKey, masterPassword, or userHandle).
 */
@JsonIgnoreProperties(ignoreUnknown = false)
public class VaultCredentialCreateRequest {

    @NotBlank(message = "rpId is required")
    @Size(max = 255, message = "rpId must not exceed 255 characters")
    private String rpId;

    @NotBlank(message = "credentialId is required")
    @Size(min = 16, max = 512, message = "credentialId must be between 16 and 512 characters")
    private String credentialId;

    @NotBlank(message = "displayName is required")
    @Size(max = 255, message = "displayName must not exceed 255 characters")
    private String displayName;

    @Size(max = 150, message = "nickname must not exceed 150 characters")
    private String nickname;

    @NotBlank(message = "encryptedBlob is required")
    @Size(min = 24, max = 24576, message = "encryptedBlob size is out of bounds")
    private String encryptedBlob;

    @NotBlank(message = "iv is required")
    @Size(min = 16, max = 32, message = "iv must be a 12-byte Base64URL string")
    private String iv;

    @Min(value = 0, message = "signCount cannot be negative")
    private long signCount = 0L;

    @Size(max = 150, message = "deviceLabel must not exceed 150 characters")
    private String deviceLabel;

    public VaultCredentialCreateRequest() {
    }

    public String getRpId() { return rpId; }
    public void setRpId(String rpId) { this.rpId = rpId; }

    public String getCredentialId() { return credentialId; }
    public void setCredentialId(String credentialId) { this.credentialId = credentialId; }

    public String getDisplayName() { return displayName; }
    public void setDisplayName(String displayName) { this.displayName = displayName; }

    public String getNickname() { return nickname; }
    public void setNickname(String nickname) { this.nickname = nickname; }

    public String getEncryptedBlob() { return encryptedBlob; }
    public void setEncryptedBlob(String encryptedBlob) { this.encryptedBlob = encryptedBlob; }

    public String getIv() { return iv; }
    public void setIv(String iv) { this.iv = iv; }

    public long getSignCount() { return signCount; }
    public void setSignCount(long signCount) { this.signCount = signCount; }

    public String getDeviceLabel() { return deviceLabel; }
    public void setDeviceLabel(String deviceLabel) { this.deviceLabel = deviceLabel; }

    @JsonAnySetter
    public void rejectUnknownField(String name, Object value) {
        throw new BadRequestException("Unrecognized or prohibited field: " + name);
    }
}
