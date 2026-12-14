package com.fido2.auth.repository;

import com.fido2.auth.entity.WebsiteCredential;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface WebsiteCredentialRepository extends JpaRepository<WebsiteCredential, UUID> {

    Optional<WebsiteCredential> findByWebsiteVaultEntryId(UUID websiteVaultEntryId);

    List<WebsiteCredential> findByUserId(UUID userId);

    void deleteByWebsiteVaultEntryId(UUID websiteVaultEntryId);
}
