package com.fido2.auth.repository;

import com.fido2.auth.entity.VaultCredential;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface VaultCredentialRepository extends JpaRepository<VaultCredential, UUID> {

    List<VaultCredential> findByUserIdOrderByCreatedAtDesc(UUID userId);

    Optional<VaultCredential> findByUserIdAndCredentialId(UUID userId, String credentialId);
}
