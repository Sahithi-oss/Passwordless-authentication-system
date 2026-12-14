package com.fido2.auth.repository;

import com.fido2.auth.entity.SecurityActivity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.UUID;

@Repository
public interface SecurityActivityRepository extends JpaRepository<SecurityActivity, UUID> {

    List<SecurityActivity> findTop100ByUserIdOrderByCreatedAtDesc(UUID userId);

    long countByUserId(UUID userId);
}
