package com.fido2.auth.repository;

import com.fido2.auth.entity.WebsiteVaultEntry;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface WebsiteVaultRepository extends JpaRepository<WebsiteVaultEntry, UUID> {

    List<WebsiteVaultEntry> findByUserIdOrderByCreatedAtDesc(UUID userId);

    Optional<WebsiteVaultEntry> findByIdAndUserId(UUID id, UUID userId);

    long countByUserId(UUID userId);

    long countByUserIdAndPasskeyStatusIgnoreCase(UUID userId, String passkeyStatus);
}
