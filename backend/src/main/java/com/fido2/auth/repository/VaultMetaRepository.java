package com.fido2.auth.repository;

import com.fido2.auth.entity.VaultMeta;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.UUID;

@Repository
public interface VaultMetaRepository extends JpaRepository<VaultMeta, UUID> {
}
