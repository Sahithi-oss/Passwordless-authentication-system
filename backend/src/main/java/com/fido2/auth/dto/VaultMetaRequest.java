package com.fido2.auth.dto;

import com.fasterxml.jackson.annotation.JsonAnySetter;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fido2.auth.exception.BadRequestException;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * Zero-knowledge vault metadata payload.
 * Rejects unknown fields so masterPassword or derived keys can never be sent.
 */
@JsonIgnoreProperties(ignoreUnknown = false)
public class VaultMetaRequest {

    @NotBlank(message = "kdfSalt is required")
    @Size(min = 16, max = 255, message = "kdfSalt must be between 16 and 255 characters")
    private String kdfSalt;

    @Min(value = 600000, message = "kdfIterations must be at least 600000")
    private int kdfIterations;

    @NotBlank(message = "keyCheckBlob is required")
    @Size(min = 16, max = 4096, message = "keyCheckBlob size is out of bounds")
    private String keyCheckBlob;

    @NotBlank(message = "keyCheckIv is required")
    @Size(min = 12, max = 128, message = "keyCheckIv size is out of bounds")
    private String keyCheckIv;

    public VaultMetaRequest() {
    }

    public String getKdfSalt() { return kdfSalt; }
    public void setKdfSalt(String kdfSalt) { this.kdfSalt = kdfSalt; }

    public int getKdfIterations() { return kdfIterations; }
    public void setKdfIterations(int kdfIterations) { this.kdfIterations = kdfIterations; }

    public String getKeyCheckBlob() { return keyCheckBlob; }
    public void setKeyCheckBlob(String keyCheckBlob) { this.keyCheckBlob = keyCheckBlob; }

    public String getKeyCheckIv() { return keyCheckIv; }
    public void setKeyCheckIv(String keyCheckIv) { this.keyCheckIv = keyCheckIv; }

    @JsonAnySetter
    public void rejectUnknownField(String name, Object value) {
        throw new BadRequestException("Unrecognized or prohibited field: " + name);
    }
}
