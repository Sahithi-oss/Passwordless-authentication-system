package com.aegiskey.demorp.repository;

import com.aegiskey.demorp.entity.DemoRpUser;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;
import java.util.UUID;

public interface DemoRpUserRepository extends JpaRepository<DemoRpUser, UUID> {
    Optional<DemoRpUser> findByUsernameIgnoreCase(String username);
    Optional<DemoRpUser> findByUserHandle(String userHandle);
}
