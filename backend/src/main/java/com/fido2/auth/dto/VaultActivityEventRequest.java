package com.fido2.auth.dto;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

@JsonIgnoreProperties(ignoreUnknown = false)
public class VaultActivityEventRequest {

    @NotBlank(message = "eventType is required")
    @Size(max = 80)
    private String eventType;

    @NotBlank(message = "description is required")
    @Size(max = 450)
    private String description;

    public VaultActivityEventRequest() {
    }

    public String getEventType() { return eventType; }
    public void setEventType(String eventType) { this.eventType = eventType; }

    public String getDescription() { return description; }
    public void setDescription(String description) { this.description = description; }
}
