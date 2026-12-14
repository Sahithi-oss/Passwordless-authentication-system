package com.fido2.auth.repository;

import com.fido2.auth.entity.PasskeyCredential;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface PasskeyCredentialRepository extends JpaRepository<PasskeyCredential, UUID> {

    List<PasskeyCredential> findByUserIdOrderByCreatedAtDesc(UUID userId);

    List<PasskeyCredential> findByUserEmailIgnoreCase(String email);

    Optional<PasskeyCredential> findByCredentialId(String credentialId);

    List<PasskeyCredential> findAllByCredentialId(String credentialId);

    Optional<PasskeyCredential> findByIdAndUserId(UUID id, UUID userId);

    long countByUserId(UUID userId);

    boolean existsByCredentialId(String credentialId);
}
