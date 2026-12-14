package com.aegiskey.demorp;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.upokecenter.cbor.CBORObject;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.hamcrest.Matchers.containsString;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class DemoRpApplicationTests {

    private static final SecureRandom RANDOM = new SecureRandom();

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Test
    void registerAndLoginOptionsUseLocalhostRpId() throws Exception {
        mockMvc.perform(post("/api/register/options")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"alice@demo.local\",\"displayName\":\"Alice\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.ceremonyId").isNotEmpty())
                .andExpect(jsonPath("$.publicKey.rp.id").value("localhost"))
                .andExpect(jsonPath("$.publicKey.challenge").isNotEmpty());

        mockMvc.perform(post("/api/login/options")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.ceremonyId").isNotEmpty())
                .andExpect(jsonPath("$.publicKey.rpId").value("localhost"))
                .andExpect(jsonPath("$.publicKey.challenge").isNotEmpty());

        mockMvc.perform(get("/api/me"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.authenticated").value(false));
    }

    @Test
    void realEs256RegistrationAndLoginVerifySucceedAndRejectTamperedSignatureOrOrigin() throws Exception {
        String email = "es256-" + Long.toHexString(RANDOM.nextLong()) + "@demo.local";

        // 1. Start registration
        MvcResult regOptRes = mockMvc.perform(post("/api/register/options")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "username", email,
                                "displayName", "ES256 Test User"
                        ))))
                .andExpect(status().isOk())
                .andReturn();

        JsonNode regOpts = objectMapper.readTree(regOptRes.getResponse().getContentAsString());
        String regCeremonyId = regOpts.get("ceremonyId").asText();
        String regChallenge = regOpts.get("publicKey").get("challenge").asText();
        String userHandleB64 = regOpts.get("publicKey").get("user").get("id").asText();

        // Generate real ECDSA P-256 keypair and 32-byte credential ID
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"), RANDOM);
        KeyPair keyPair = kpg.generateKeyPair();
        byte[] credId = new byte[32];
        RANDOM.nextBytes(credId);
        String credIdB64 = b64Url(credId);

        // Build real W3C WebAuthn attestation response ("none" format)
        ObjectNode regCredential = buildRegistrationCredential(
                credId, keyPair, regChallenge, "http://localhost:8081", "localhost"
        );

        MvcResult regVerifyRes = mockMvc.perform(post("/api/register/verify")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "ceremonyId", regCeremonyId,
                                "credential", regCredential
                        ))))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.username").value(email))
                .andExpect(jsonPath("$.credentialId").value(credIdB64))
                .andReturn();

        MockHttpSession regSession = (MockHttpSession) regVerifyRes.getRequest().getSession(false);
        mockMvc.perform(get("/api/me").session(regSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.authenticated").value(true))
                .andExpect(jsonPath("$.username").value(email));

        // 2. Genuine login assertion with signCount = 1 succeeds
        MvcResult loginOptRes = mockMvc.perform(post("/api/login/options")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("username", email))))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode loginOpts = objectMapper.readTree(loginOptRes.getResponse().getContentAsString());
        String loginCeremonyId = loginOpts.get("ceremonyId").asText();
        String loginChallenge = loginOpts.get("publicKey").get("challenge").asText();

        ObjectNode validAssertion = buildAssertionCredential(
                credId, keyPair, userHandleB64, loginChallenge, "http://localhost:8081", "localhost", 1, false
        );

        mockMvc.perform(post("/api/login/verify")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "ceremonyId", loginCeremonyId,
                                "credential", validAssertion
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value(email))
                .andExpect(jsonPath("$.signatureCount").value(1));

        // 3. Tampered ECDSA signature must be rejected (400 Bad Request)
        MvcResult badSigOptRes = mockMvc.perform(post("/api/login/options")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("username", email))))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode badSigOpts = objectMapper.readTree(badSigOptRes.getResponse().getContentAsString());
        ObjectNode badSigAssertion = buildAssertionCredential(
                credId, keyPair, userHandleB64,
                badSigOpts.get("publicKey").get("challenge").asText(),
                "http://localhost:8081", "localhost", 2, true
        );
        mockMvc.perform(post("/api/login/verify")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "ceremonyId", badSigOpts.get("ceremonyId").asText(),
                                "credential", badSigAssertion
                        ))))
                .andExpect(status().isBadRequest());

        // 4. Wrong origin (phishing host http://127.0.0.1:8081) must be rejected (400 Bad Request)
        MvcResult badOriginOptRes = mockMvc.perform(post("/api/login/options")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("username", email))))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode badOriginOpts = objectMapper.readTree(badOriginOptRes.getResponse().getContentAsString());
        ObjectNode badOriginAssertion = buildAssertionCredential(
                credId, keyPair, userHandleB64,
                badOriginOpts.get("publicKey").get("challenge").asText(),
                "http://127.0.0.1:8081", "localhost", 3, false
        );
        mockMvc.perform(post("/api/login/verify")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "ceremonyId", badOriginOpts.get("ceremonyId").asText(),
                                "credential", badOriginAssertion
                        ))))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error", containsString("origin mismatch")));

        // 5. Replay of already-consumed ceremonyId/challenge is rejected
        mockMvc.perform(post("/api/login/verify")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "ceremonyId", loginCeremonyId,
                                "credential", validAssertion
                        ))))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error", containsString("used or unknown challenge")));

        // 6. Replay with stale/non-incrementing signCount (signCount=1 <= stored 1) is rejected
        MvcResult replayCountOptRes = mockMvc.perform(post("/api/login/options")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("username", email))))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode replayCountOpts = objectMapper.readTree(replayCountOptRes.getResponse().getContentAsString());
        ObjectNode staleCountAssertion = buildAssertionCredential(
                credId, keyPair, userHandleB64,
                replayCountOpts.get("publicKey").get("challenge").asText(),
                "http://localhost:8081", "localhost", 1, false
        );
        mockMvc.perform(post("/api/login/verify")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "ceremonyId", replayCountOpts.get("ceremonyId").asText(),
                                "credential", staleCountAssertion
                        ))))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error", containsString("counter replay")));

        // 7. Ceremony logs record structured verification steps including origin mismatch
        mockMvc.perform(get("/api/ceremony-logs"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].step").isNotEmpty());
    }

    @Test
    void passwordBaselineSupportsDualAccountAndRateLimitsWrongGuesses() throws Exception {
        String email = "pw-" + Long.toHexString(RANDOM.nextLong()) + "@demo.local";

        // Register password (BCrypt)
        mockMvc.perform(post("/api/password/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "username", email,
                                "displayName", "Password Baseline User",
                                "password", "BaselinePass#2026"
                        ))))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.authenticated").value(true))
                .andExpect(jsonPath("$.authMethod").value("PASSWORD"));

        // Valid password login succeeds
        mockMvc.perform(post("/api/password/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "username", email,
                                "password", "BaselinePass#2026"
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.authenticated").value(true));

        // Same account can also register a passkey (dual password + passkey account)
        mockMvc.perform(post("/api/register/options")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "username", email,
                                "displayName", "Password Baseline User"
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicKey.rp.id").value("localhost"));

        // 4 wrong guesses return 401 Unauthorized; 5th triggers 429 lockout
        for (int i = 1; i <= 4; i++) {
            mockMvc.perform(post("/api/password/login")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "username", email,
                                    "password", "wrong-guess-" + i
                            ))))
                    .andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$.error").value("Invalid email or password"));
        }
        mockMvc.perform(post("/api/password/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "username", email,
                                "password", "wrong-guess-5"
                        ))))
                .andExpect(status().isTooManyRequests())
                .andExpect(jsonPath("$.error", containsString("locked")));

        // Correct password while locked out is still rejected with 429
        mockMvc.perform(post("/api/password/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "username", email,
                                "password", "BaselinePass#2026"
                        ))))
                .andExpect(status().isTooManyRequests())
                .andExpect(jsonPath("$.error", containsString("locked")));
    }

    private ObjectNode buildRegistrationCredential(
            byte[] credId, KeyPair keyPair, String challenge, String origin, String rpId) throws Exception {
        ObjectNode clientData = objectMapper.createObjectNode();
        clientData.put("type", "webauthn.create");
        clientData.put("challenge", challenge);
        clientData.put("origin", origin);
        clientData.put("crossOrigin", false);
        byte[] clientDataBytes = objectMapper.writeValueAsString(clientData).getBytes(StandardCharsets.UTF_8);

        byte[] rpIdHash = MessageDigest.getInstance("SHA-256").digest(rpId.getBytes(StandardCharsets.UTF_8));
        ECPublicKey pub = (ECPublicKey) keyPair.getPublic();
        byte[] x = toFixed32(pub.getW().getAffineX().toByteArray());
        byte[] y = toFixed32(pub.getW().getAffineY().toByteArray());

        CBORObject coseKey = CBORObject.NewMap();
        coseKey.set(CBORObject.FromObject(1), CBORObject.FromObject(2));
        coseKey.set(CBORObject.FromObject(3), CBORObject.FromObject(-7));
        coseKey.set(CBORObject.FromObject(-1), CBORObject.FromObject(1));
        coseKey.set(CBORObject.FromObject(-2), CBORObject.FromObject(x));
        coseKey.set(CBORObject.FromObject(-3), CBORObject.FromObject(y));

        ByteArrayOutputStream authData = new ByteArrayOutputStream();
        authData.write(rpIdHash);
        authData.write((byte) 0x5D); // UP|UV|BE|BS|AT
        authData.write(ByteBuffer.allocate(4).putInt(0).array());
        authData.write(new byte[16]); // 16-byte zero AAGUID
        authData.write(ByteBuffer.allocate(2).putShort((short) credId.length).array());
        authData.write(credId);
        authData.write(coseKey.EncodeToBytes());

        CBORObject attObj = CBORObject.NewMap();
        attObj.set("fmt", CBORObject.FromObject("none"));
        attObj.set("attStmt", CBORObject.NewMap());
        attObj.set("authData", CBORObject.FromObject(authData.toByteArray()));

        String credIdB64 = b64Url(credId);
        ObjectNode resp = objectMapper.createObjectNode();
        resp.put("clientDataJSON", b64Url(clientDataBytes));
        resp.put("attestationObject", b64Url(attObj.EncodeToBytes()));
        resp.putArray("transports").add("internal");

        ObjectNode root = objectMapper.createObjectNode();
        root.put("id", credIdB64);
        root.put("rawId", credIdB64);
        root.put("type", "public-key");
        root.set("response", resp);
        root.set("clientExtensionResults", objectMapper.createObjectNode());
        return root;
    }

    private ObjectNode buildAssertionCredential(
            byte[] credId, KeyPair keyPair, String userHandleB64, String challenge,
            String origin, String rpId, int signCount, boolean corruptSignature) throws Exception {
        ObjectNode clientData = objectMapper.createObjectNode();
        clientData.put("type", "webauthn.get");
        clientData.put("challenge", challenge);
        clientData.put("origin", origin);
        clientData.put("crossOrigin", false);
        byte[] clientDataBytes = objectMapper.writeValueAsString(clientData).getBytes(StandardCharsets.UTF_8);

        byte[] rpIdHash = MessageDigest.getInstance("SHA-256").digest(rpId.getBytes(StandardCharsets.UTF_8));
        ByteArrayOutputStream authDataStream = new ByteArrayOutputStream();
        authDataStream.write(rpIdHash);
        authDataStream.write((byte) 0x1D); // UP|UV|BE|BS
        authDataStream.write(ByteBuffer.allocate(4).putInt(signCount).array());
        byte[] authData = authDataStream.toByteArray();

        byte[] clientDataHash = MessageDigest.getInstance("SHA-256").digest(clientDataBytes);
        ByteArrayOutputStream signedPayload = new ByteArrayOutputStream();
        signedPayload.write(authData);
        signedPayload.write(clientDataHash);

        Signature ecdsa = Signature.getInstance("SHA256withECDSA");
        ecdsa.initSign(keyPair.getPrivate());
        ecdsa.update(signedPayload.toByteArray());
        byte[] sig = ecdsa.sign();
        if (corruptSignature) {
            sig[sig.length - 1] ^= 0x55;
        }

        String credIdB64 = b64Url(credId);
        ObjectNode resp = objectMapper.createObjectNode();
        resp.put("clientDataJSON", b64Url(clientDataBytes));
        resp.put("authenticatorData", b64Url(authData));
        resp.put("signature", b64Url(sig));
        resp.put("userHandle", userHandleB64);

        ObjectNode root = objectMapper.createObjectNode();
        root.put("id", credIdB64);
        root.put("rawId", credIdB64);
        root.put("type", "public-key");
        root.set("response", resp);
        root.set("clientExtensionResults", objectMapper.createObjectNode());
        return root;
    }

    private static byte[] toFixed32(byte[] raw) {
        if (raw.length == 32) return raw;
        if (raw.length > 32) return Arrays.copyOfRange(raw, raw.length - 32, raw.length);
        byte[] out = new byte[32];
        System.arraycopy(raw, 0, out, 32 - raw.length, raw.length);
        return out;
    }

    private static String b64Url(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
