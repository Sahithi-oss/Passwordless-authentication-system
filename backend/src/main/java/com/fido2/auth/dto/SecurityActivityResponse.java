package com.fido2.auth.dto;

import java.time.Instant;
import java.util.UUID;

public class SecurityActivityResponse {

    private UUID id;
    private String eventType;
    private String description;
    private Instant createdAt;

    public SecurityActivityResponse() {
    }

    public SecurityActivityResponse(UUID id, String eventType, String description, Instant createdAt) {
        this.id = id;
        this.eventType = eventType;
        this.description = description;
        this.createdAt = createdAt;
    }

    public UUID getId() {
        return id;
    }

    public void setId(UUID id) {
        this.id = id;
    }

    public String getEventType() {
        return eventType;
    }

    public void setEventType(String eventType) {
        this.eventType = eventType;
    }

    public String getDescription() {
        return description;
    }

    public void setDescription(String description) {
        this.description = description;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(Instant createdAt) {
        this.createdAt = createdAt;
    }
}
