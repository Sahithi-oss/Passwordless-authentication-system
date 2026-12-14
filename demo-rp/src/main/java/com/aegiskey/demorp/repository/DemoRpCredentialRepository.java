package com.aegiskey.demorp.repository;

import com.aegiskey.demorp.entity.DemoRpCredential;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface DemoRpCredentialRepository extends JpaRepository<DemoRpCredential, UUID> {
    List<DemoRpCredential> findByUserId(UUID userId);
    Optional<DemoRpCredential> findByCredentialId(String credentialId);
    List<DemoRpCredential> findAllByOrderByCreatedAtDesc();
}
