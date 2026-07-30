/*
 * Copyright 2025 OmniOne.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.omnione.did.opendidvc.crypto.impl;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.util.Base64;
import org.bouncycastle.jce.ECNamedCurveTable;
import org.bouncycastle.jce.spec.ECNamedCurveParameterSpec;
import org.bouncycastle.math.ec.ECPoint;
import org.omnione.did.opendidvc.crypto.CurveType;
import org.omnione.did.opendidvc.crypto.ProofVerifier;
import org.omnione.did.opendidvc.crypto.util.EcdsaSignatureVerifier;
import org.omnione.did.opendidvc.exception.OpenDIDVCErrorCode;
import org.omnione.did.opendidvc.exception.OpenDIDVCException;

/**
 * Verifier for Secp256r1Signature2018 (ECDSA with P-256 curve and SHA-256).
 *
 * <p>This class implements cryptographic verification of digital signatures using the ECDSA
 * algorithm with the NIST P-256 (secp256r1) elliptic curve. It supports:
 *
 * <ul>
 *   <li><strong>Signature Format:</strong> Compact format (65 bytes = 64-byte ECDSA signature +
 *       1-byte recovery ID)
 *   <li><strong>Public Key Format:</strong> Compressed EC public key (33 bytes)
 *   <li><strong>Hash Algorithm:</strong> SHA-256
 *   <li><strong>Encoding Support:</strong> Multibase (base58, base64, hex), standard Base64,
 *       and URL-safe Base64
 * </ul>
 *
 * <p>The verification process:
 * <ol>
 *   <li>Hashes the input message with SHA-256
 *   <li>Decodes the signature value from various encoding formats
 *   <li>Compresses the EC public key to 33 bytes
 *   <li>Delegates to {@link EcdsaSignatureVerifier} for cryptographic verification
 * </ol>
 *
 * <p>This implementation uses BouncyCastle for EC operations and does not depend on external
 * crypto SDKs.
 *
 * @since 1.0.0
 * @see EcdsaSignatureVerifier
 * @see CurveType
 * @see ProofVerifier
 */
public class Secp256r1Verifier implements ProofVerifier {

  private final byte[] compressedPublicKey;

  /**
   * Creates a Secp256r1Verifier with the given public key.
   *
   * @param publicKey the EC public key (must be P-256/secp256r1 curve)
   * @throws OpenDIDVCException if the key is invalid
   */
  public Secp256r1Verifier(PublicKey publicKey) throws OpenDIDVCException {
    if (!(publicKey instanceof ECPublicKey)) {
      throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_INVALID_PUBLIC_KEY,
          "Public key must be an ECPublicKey for Secp256r1Signature2018");
    }
    this.compressedPublicKey = compressPublicKey((ECPublicKey) publicKey);
  }

  /**
   * Verifies a Secp256r1 compact signature.
   *
   * @param message the original message bytes
   * @param signatureValue the multibase/base64-encoded compact signature value
   * @return true if signature is valid, false otherwise
   * @throws OpenDIDVCException if verification fails
   */
  @Override
  public boolean verify(byte[] message, String signatureValue) throws OpenDIDVCException {
    if (message == null || message.length == 0) {
      throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_MESSAGE_REQUIRED);
    }

    if (signatureValue == null || signatureValue.trim().isEmpty()) {
      throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_SIGNATURE_VALUE_REQUIRED);
    }

    try {
      // 1. Decode the compact signature
      byte[] compactSignature = decodeSignatureValue(signatureValue);

      // 2. Verify using internal ECDSA implementation (will hash internally with SHA-256)
      EcdsaSignatureVerifier.verifyCompactSignatureWithCompressedKey(
          compressedPublicKey,
          message,  // Pass original message, not hashed
          compactSignature,
          CurveType.SECP256R1);

      return true;

    } catch (OpenDIDVCException e) {
      throw e;
    } catch (Exception e) {
      throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_SIGNATURE_VERIFICATION_FAILED, e);
    }
  }

  /**
   * Hashes data with SHA-256.
   */
  private byte[] hashSHA256(byte[] data) throws OpenDIDVCException {
    try {
      MessageDigest digest = MessageDigest.getInstance("SHA-256");
      return digest.digest(data);
    } catch (Exception e) {
      throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_HASH_OPERATION_FAILED, e);
    }
  }

  /**
   * Compresses an EC public key to 33-byte format.
   */
  private byte[] compressPublicKey(ECPublicKey publicKey) throws OpenDIDVCException {
    try {
      ECNamedCurveParameterSpec spec = ECNamedCurveTable.getParameterSpec("secp256r1");
      byte[] encoded = publicKey.getEncoded();

      // Extract the uncompressed point (65 bytes: 0x04 + 32-byte X + 32-byte Y)
      // X.509 encoding has headers, so we need to find the actual point data
      byte[] point = extractUncompressedPoint(encoded);

      // Decode and compress
      ECPoint ecPoint = spec.getCurve().decodePoint(point);
      return ecPoint.getEncoded(true); // Compressed format
    } catch (Exception e) {
      throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_KEY_COMPRESSION_FAILED, e);
    }
  }

  /**
   * Extracts uncompressed point from X.509 encoded key.
   */
  private byte[] extractUncompressedPoint(byte[] x509Encoded) {
    // X.509 format typically has the uncompressed point (65 bytes) at the end
    if (x509Encoded.length >= 65) {
      byte[] point = new byte[65];
      System.arraycopy(x509Encoded, x509Encoded.length - 65, point, 0, 65);
      if (point[0] == 0x04) { // Uncompressed point marker
        return point;
      }
    }
    // Fallback: return as is
    return x509Encoded;
  }

  /**
   * Decodes signature value from various formats.
   */
  private byte[] decodeSignatureValue(String signatureValue) throws OpenDIDVCException {
    if (signatureValue == null || signatureValue.isEmpty()) {
      throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_SIGNATURE_VALUE_REQUIRED);
    }

    // Check for multibase format
    char firstChar = signatureValue.charAt(0);
    if (isMultibasePrefix(firstChar)) {
      return decodeMultibase(signatureValue);
    }

    // Try standard Base64
    try {
      return Base64.getDecoder().decode(signatureValue);
    } catch (IllegalArgumentException e1) {
      try {
        return Base64.getUrlDecoder().decode(signatureValue);
      } catch (IllegalArgumentException e2) {
        throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_SIGNATURE_DECODE_FAILED, e2);
      }
    }
  }

  private boolean isMultibasePrefix(char c) {
    return c == 'z' || c == 'Z' || c == 'm' || c == 'M' ||
           c == 'u' || c == 'U' || c == 'f' || c == 'F' ||
           c == 'b' || c == 'B';
  }

  private byte[] decodeMultibase(String multibaseString) throws OpenDIDVCException {
    if (multibaseString.length() < 2) {
      throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_SIGNATURE_DECODE_FAILED,
          "Invalid multibase string");
    }

    char prefix = multibaseString.charAt(0);
    String encoded = multibaseString.substring(1);

    try {
      switch (prefix) {
        case 'z':
        case 'Z':
          return decodeBase58(encoded);
        case 'm':
        case 'M':
          return Base64.getDecoder().decode(padBase64(encoded));
        case 'u':
        case 'U':
          return Base64.getUrlDecoder().decode(padBase64(encoded));
        case 'f':
        case 'F':
          return decodeHex(encoded);
        default:
          throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_SIGNATURE_DECODE_FAILED,
              "Unsupported multibase prefix: " + prefix);
      }
    } catch (Exception e) {
      throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_SIGNATURE_DECODE_FAILED, e);
    }
  }

  private byte[] decodeBase58(String base58String) throws OpenDIDVCException {
    try {
      byte[] decoded = org.omnione.did.opendidvc.crypto.Base58.decode(base58String);
      if (decoded == null) {
        throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_SIGNATURE_DECODE_FAILED,
            "invalid Base58 input");
      }
      return decoded;
    } catch (OpenDIDVCException e) {
      throw e;
    } catch (Exception e) {
      throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_SIGNATURE_DECODE_FAILED, e);
    }
  }

  private byte[] decodeHex(String hexString) throws OpenDIDVCException {
    try {
      if (hexString.length() % 2 != 0) {
        throw new IllegalArgumentException("Hex string must have even length");
      }
      byte[] bytes = new byte[hexString.length() / 2];
      for (int i = 0; i < bytes.length; i++) {
        int index = i * 2;
        bytes[i] = (byte) Integer.parseInt(hexString.substring(index, index + 2), 16);
      }
      return bytes;
    } catch (Exception e) {
      throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_SIGNATURE_DECODE_FAILED, e);
    }
  }

  private String padBase64(String base64) {
    int paddingCount = (4 - (base64.length() % 4)) % 4;
    StringBuilder sb = new StringBuilder(base64);
    for (int i = 0; i < paddingCount; i++) {
      sb.append('=');
    }
    return sb.toString();
  }
}
