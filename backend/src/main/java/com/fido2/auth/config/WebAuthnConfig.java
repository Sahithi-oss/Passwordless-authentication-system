package com.fido2.auth.config;

import com.fido2.auth.service.YubicoCredentialRepository;
import com.yubico.webauthn.RelyingParty;
import com.yubico.webauthn.data.AttestationConveyancePreference;
import com.yubico.webauthn.data.RelyingPartyIdentity;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Configures the official Yubico java-webauthn-server RelyingParty bean.
 *
 * Security Note:
 * - Strictly enforces the configured RP ID and allowed Frontend Origins.
 * - Uses Yubico's validated cryptographic signature verification (never custom crypto).
 * - Validates signature counters to detect cloned authenticators where supported.
 */
@Configuration
public class WebAuthnConfig {

    @Bean
    public RelyingParty relyingParty(
            WebAuthnProperties properties,
            YubicoCredentialRepository credentialRepository) {

        RelyingPartyIdentity rpIdentity = RelyingPartyIdentity.builder()
                .id(properties.getRpId())
                .name(properties.getRpName())
                .build();

        return RelyingParty.builder()
                .identity(rpIdentity)
                .credentialRepository(credentialRepository)
                .origins(properties.getAllowedOriginSet())
                .attestationConveyancePreference(AttestationConveyancePreference.NONE)
                .allowOriginPort(false)
                .allowOriginSubdomain(false)
                .validateSignatureCounter(true)
                .build();
    }
}
