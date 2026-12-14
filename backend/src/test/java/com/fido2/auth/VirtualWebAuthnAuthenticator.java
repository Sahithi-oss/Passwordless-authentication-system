package com.fido2.auth;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.upokecenter.cbor.CBORObject;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.Base64;

/**
 * Software FIDO2 / WebAuthn Authenticator for automated JUnit testing.
 *
 * Uses real Java ECDSA P-256 (ES256, alg -7) key pairs and CBOR encoding (via PeterO CBOR,
 * which is included transitively by Yubico webauthn-server-core) to construct genuine
 * W3C WebAuthn Attestation and Assertion responses that pass Yubico's cryptographic checks.
 */
public class VirtualWebAuthnAuthenticator {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final SecureRandom RANDOM = new SecureRandom();

    public record EmulatedCredential(
            byte[] credentialId,
            KeyPair keyPair,
            byte[] userHandle
    ) {
        public String credentialIdBase64Url() {
            return base64Url(credentialId);
        }
    }

    public static EmulatedCredential generateCredential(byte[] userHandle) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"), RANDOM);
        KeyPair keyPair = kpg.generateKeyPair();

        byte[] credId = new byte[32];
        RANDOM.nextBytes(credId);
        return new EmulatedCredential(credId, keyPair, userHandle);
    }

    /**
     * Builds a valid W3C PublicKeyCredential JSON for navigator.credentials.create()
     */
    public static JsonNode createAttestationResponse(
            EmulatedCredential cred,
            String challengeBase64Url,
            String origin,
            String rpId,
            int signCount) throws Exception {

        ObjectNode clientData = MAPPER.createObjectNode();
        clientData.put("type", "webauthn.create");
        clientData.put("challenge", challengeBase64Url);
        clientData.put("origin", origin);
        clientData.put("crossOrigin", false);
        byte[] clientDataBytes = MAPPER.writeValueAsString(clientData).getBytes(StandardCharsets.UTF_8);

        byte[] rpIdHash = sha256(rpId.getBytes(StandardCharsets.UTF_8));
        // Flags: UP (0x01) | UV (0x04) | BE (0x08) | BS (0x10) | AT (0x40) = 0x5D
        byte flags = (byte) 0x5D;
        byte[] counterBytes = ByteBuffer.allocate(4).putInt(signCount).array();

        byte[] aaguid = new byte[16];
        byte[] credIdLenBytes = ByteBuffer.allocate(2).putShort((short) cred.credentialId().length).array();
        byte[] cosePublicKeyBytes = encodeEcPublicKeyToCose((ECPublicKey) cred.keyPair().getPublic());

        ByteArrayOutputStream authDataStream = new ByteArrayOutputStream();
        authDataStream.write(rpIdHash);
        authDataStream.write(flags);
        authDataStream.write(counterBytes);
        authDataStream.write(aaguid);
        authDataStream.write(credIdLenBytes);
        authDataStream.write(cred.credentialId());
        authDataStream.write(cosePublicKeyBytes);
        byte[] authData = authDataStream.toByteArray();

        CBORObject attestationObject = CBORObject.NewMap();
        attestationObject.set("fmt", CBORObject.FromObject("none"));
        attestationObject.set("authData", CBORObject.FromObject(authData));
        attestationObject.set("attStmt", CBORObject.NewMap());
        byte[] attestationObjectBytes = attestationObject.EncodeToBytes();

        String credIdB64 = base64Url(cred.credentialId());

        ObjectNode responseNode = MAPPER.createObjectNode();
        responseNode.put("clientDataJSON", base64Url(clientDataBytes));
        responseNode.put("attestationObject", base64Url(attestationObjectBytes));
        responseNode.putArray("transports").add("internal");

        ObjectNode root = MAPPER.createObjectNode();
        root.put("id", credIdB64);
        root.put("rawId", credIdB64);
        root.put("type", "public-key");
        root.set("response", responseNode);
        root.set("clientExtensionResults", MAPPER.createObjectNode());
        return root;
    }

    /**
     * Builds a valid W3C PublicKeyCredential JSON for navigator.credentials.get()
     */
    public static JsonNode createAssertionResponse(
            EmulatedCredential cred,
            String challengeBase64Url,
            String origin,
            String rpId,
            int signCount,
            boolean corruptSignature) throws Exception {

        ObjectNode clientData = MAPPER.createObjectNode();
        clientData.put("type", "webauthn.get");
        clientData.put("challenge", challengeBase64Url);
        clientData.put("origin", origin);
        clientData.put("crossOrigin", false);
        byte[] clientDataBytes = MAPPER.writeValueAsString(clientData).getBytes(StandardCharsets.UTF_8);

        byte[] rpIdHash = sha256(rpId.getBytes(StandardCharsets.UTF_8));
        // Flags: UP (0x01) | UV (0x04) | BE (0x08) | BS (0x10) = 0x1D
        byte flags = (byte) 0x1D;
        byte[] counterBytes = ByteBuffer.allocate(4).putInt(signCount).array();

        ByteArrayOutputStream authDataStream = new ByteArrayOutputStream();
        authDataStream.write(rpIdHash);
        authDataStream.write(flags);
        authDataStream.write(counterBytes);
        byte[] authData = authDataStream.toByteArray();

        byte[] clientDataHash = sha256(clientDataBytes);
        ByteArrayOutputStream signedData = new ByteArrayOutputStream();
        signedData.write(authData);
        signedData.write(clientDataHash);

        Signature ecdsa = Signature.getInstance("SHA256withECDSA");
        ecdsa.initSign(cred.keyPair().getPrivate());
        ecdsa.update(signedData.toByteArray());
        byte[] signatureBytes = ecdsa.sign();

        if (corruptSignature) {
            signatureBytes[signatureBytes.length - 1] ^= 0x55;
        }

        String credIdB64 = base64Url(cred.credentialId());

        ObjectNode responseNode = MAPPER.createObjectNode();
        responseNode.put("authenticatorData", base64Url(authData));
        responseNode.put("clientDataJSON", base64Url(clientDataBytes));
        responseNode.put("signature", base64Url(signatureBytes));
        responseNode.put("userHandle", base64Url(cred.userHandle()));

        ObjectNode root = MAPPER.createObjectNode();
        root.put("id", credIdB64);
        root.put("rawId", credIdB64);
        root.put("type", "public-key");
        root.set("response", responseNode);
        root.set("clientExtensionResults", MAPPER.createObjectNode());
        return root;
    }

    private static byte[] encodeEcPublicKeyToCose(ECPublicKey publicKey) {
        byte[] x = toFixed32Bytes(publicKey.getW().getAffineX().toByteArray());
        byte[] y = toFixed32Bytes(publicKey.getW().getAffineY().toByteArray());

        CBORObject coseKey = CBORObject.NewMap();
        coseKey.set(CBORObject.FromObject(1), CBORObject.FromObject(2));   // kty: EC2
        coseKey.set(CBORObject.FromObject(3), CBORObject.FromObject(-7));  // alg: ES256
        coseKey.set(CBORObject.FromObject(-1), CBORObject.FromObject(1));  // crv: P-256
        coseKey.set(CBORObject.FromObject(-2), CBORObject.FromObject(x));  // x coordinate
        coseKey.set(CBORObject.FromObject(-3), CBORObject.FromObject(y));  // y coordinate
        return coseKey.EncodeToBytes();
    }

    private static byte[] toFixed32Bytes(byte[] raw) {
        if (raw.length == 32) {
            return raw;
        }
        if (raw.length > 32) {
            return Arrays.copyOfRange(raw, raw.length - 32, raw.length);
        }
        byte[] padded = new byte[32];
        System.arraycopy(raw, 0, padded, 32 - raw.length, raw.length);
        return padded;
    }

    private static byte[] sha256(byte[] input) throws NoSuchAlgorithmException {
        return MessageDigest.getInstance("SHA-256").digest(input);
    }

    public static String base64Url(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    public static byte[] fromBase64Url(String str) {
        return Base64.getUrlDecoder().decode(str);
    }
}
