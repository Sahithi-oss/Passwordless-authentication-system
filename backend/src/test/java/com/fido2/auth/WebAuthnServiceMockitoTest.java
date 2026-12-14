package com.fido2.auth;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fido2.auth.config.WebAuthnProperties;
import com.fido2.auth.entity.PasskeyCredential;
import com.fido2.auth.entity.User;
import com.fido2.auth.exception.BadRequestException;
import com.fido2.auth.exception.UnauthorizedException;
import com.fido2.auth.repository.PasskeyCredentialRepository;
import com.fido2.auth.repository.UserRepository;
import com.fido2.auth.service.ChallengeCeremonyStore;
import com.fido2.auth.service.UserService;
import com.fido2.auth.service.WebAuthnService;
import com.yubico.webauthn.RelyingParty;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.*;

/**
 * Unit tests using JUnit 5 and Mockito for WebAuthnService credential ownership
 * and account lockout protection rules.
 */
@ExtendWith(MockitoExtension.class)
class WebAuthnServiceMockitoTest {

    @Mock
    private RelyingParty relyingParty;

    @Mock
    private UserRepository userRepository;

    @Mock
    private PasskeyCredentialRepository credentialRepository;

    @Mock
    private UserService userService;

    private WebAuthnService webAuthnService;

    @BeforeEach
    void setUp() {
        WebAuthnProperties props = new WebAuthnProperties();
        ChallengeCeremonyStore store = new ChallengeCeremonyStore(props);
        webAuthnService = new WebAuthnService(
                relyingParty,
                props,
                store,
                userRepository,
                credentialRepository,
                userService,
                new ObjectMapper()
        );
    }

    @Test
    @DisplayName("Mockito: Rejects deletion of a credential belonging to a different user")
    void deleteCredentialRejectsDifferentOwner() {
        UUID ownerId = UUID.randomUUID();
        UUID attackerId = UUID.randomUUID();
        UUID credentialId = UUID.randomUUID();

        User owner = new User(ownerId, "owner@example.edu", "Owner", "handle1", "$2a$12$hash", Instant.now());
        PasskeyCredential credential = new PasskeyCredential();
        credential.setId(credentialId);
        credential.setUser(owner);

        when(credentialRepository.findById(credentialId)).thenReturn(Optional.of(credential));

        assertThatThrownBy(() -> webAuthnService.deleteCredential(credentialId, attackerId))
                .isInstanceOf(UnauthorizedException.class)
                .hasMessageContaining("not authorized to delete");

        verify(credentialRepository, never()).delete(any());
    }

    @Test
    @DisplayName("Mockito: Prevents lockout when deleting last passkey if user has no recovery password hash")
    void deleteCredentialPreventsAccountLockoutWithoutPassword() {
        UUID userId = UUID.randomUUID();
        UUID credentialId = UUID.randomUUID();

        User ownerWithoutPassword = new User(userId, "user@example.edu", "User", "handle1", "", Instant.now());
        PasskeyCredential credential = new PasskeyCredential();
        credential.setId(credentialId);
        credential.setUser(ownerWithoutPassword);

        when(credentialRepository.findById(credentialId)).thenReturn(Optional.of(credential));
        when(credentialRepository.countByUserId(userId)).thenReturn(1L);

        assertThatThrownBy(() -> webAuthnService.deleteCredential(credentialId, userId))
                .isInstanceOf(BadRequestException.class)
                .hasMessageContaining("Cannot delete your last passkey");

        verify(credentialRepository, never()).delete(any());
    }
}
