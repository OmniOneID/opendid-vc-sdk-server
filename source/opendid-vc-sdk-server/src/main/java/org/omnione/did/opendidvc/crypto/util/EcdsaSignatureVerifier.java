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

package org.omnione.did.opendidvc.crypto.util;

import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.KeySpec;
import org.bouncycastle.jce.ECNamedCurveTable;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jce.spec.ECNamedCurveParameterSpec;
import org.bouncycastle.jce.spec.ECPublicKeySpec;
import org.bouncycastle.math.ec.ECPoint;
import org.omnione.did.opendidvc.crypto.CurveType;
import org.omnione.did.opendidvc.exception.OpenDIDVCErrorCode;
import org.omnione.did.opendidvc.exception.OpenDIDVCException;

/**
 * ECDSA signature verifier using BouncyCastle for cryptographic operations.
 * Handles ECDSA signature verification with support for compressed public keys and compact signature format.
 *
 * <p>This class replaces external crypto-SDK dependencies by directly implementing ECDSA verification
 * using BouncyCastle's EC operations.
 *
 * <p><strong>Supported Curves:</strong>
 * <ul>
 *   <li>Secp256r1 (NIST P-256): 256-bit elliptic curve
 *   <li>Secp256k1: Bitcoin/Ethereum curve (future support)
 * </ul>
 *
 * <p><strong>Key Format:</strong>
 * <ul>
 *   <li>Input: Compressed EC public key (33 bytes)
 *   <li>Output: ECDSA verification result (true/false)
 * </ul>
 *
 * <p><strong>Signature Format:</strong>
 * <ul>
 *   <li>Compact format: 65 bytes total
 *   <li>Structure: [1-byte recovery ID] + [64-byte ECDSA signature (R|S)]
 *   <li>R and S: 32 bytes each (for 256-bit curves)
 * </ul>
 *
 * @since 1.0.0
 * @see CurveType
 */
public class EcdsaSignatureVerifier {

  private static final int SECP256_SIGNATURE_LENGTH = 64;
  private static final int COMPACT_SIGNATURE_LENGTH = 65;
  private static final int RECOVERY_ID_INDEX = 1;
  private static final int COORDINATE_LENGTH = 32;

  private static final String ECDSA_ALGORITHM = "SHA256withECDSA";

  /**
   * Verifies an ECDSA signature with a compressed public key.
   *
   * <p>This method performs the following steps:
   * <ol>
   *   <li>Validates input parameters (non-null, non-empty)
   *   <li>Decompresses the 33-byte compressed public key to 65 bytes
   *   <li>Extracts R and S values from the 65-byte compact signature
   *   <li>Constructs an ECPublicKey from decompressed coordinates
   *   <li>Performs ECDSA signature verification using SHA-256 (hashing is done internally)
   * </ol>
   *
   * @param compressedPublicKey 33-byte compressed ECDSA public key (with 0x02 or 0x03 prefix)
   * @param message the original message to verify (will be hashed internally with SHA-256)
   * @param compactSignature 65-byte compact ECDSA signature (1-byte recovery ID + 64-byte sig)
   * @param curveType the elliptic curve specification (e.g., SECP256R1)
   * @throws OpenDIDVCException if verification fails or parameters are invalid
   */
  public static void verifyCompactSignatureWithCompressedKey(
      byte[] compressedPublicKey,
      byte[] message,
      byte[] compactSignature,
      CurveType curveType)
      throws OpenDIDVCException {

    // Validate input parameters
    validateInputs(compressedPublicKey, message, compactSignature, curveType);

    try {
      // Step 1: Decompress the 33-byte compressed public key to 65 bytes
      byte[] uncompressedPublicKey = decompressPublicKey(compressedPublicKey, curveType);

      // Step 2: Extract R and S values from compact signature
      byte[] rValue = extractCoordinate(compactSignature, RECOVERY_ID_INDEX);
      byte[] sValue = extractCoordinate(compactSignature, RECOVERY_ID_INDEX + COORDINATE_LENGTH);

      // Step 3: Convert R and S to DER format for ECDSA algorithm
      byte[] derSignature = encodeDERSignature(rValue, sValue);

      // Step 4: Create PublicKey object from uncompressed key
      PublicKey publicKey =
          constructPublicKeyFromUncompressed(uncompressedPublicKey, curveType);

      // Step 5: Perform ECDSA verification (SHA-256 hashing done internally)
      performEcdsaVerification(publicKey, message, derSignature);

    } catch (OpenDIDVCException e) {
      throw e;
    } catch (Exception e) {
      throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_SIGNATURE_VERIFICATION_FAILED, e);
    }
  }

  /**
   * Validates all input parameters before processing.
   *
   * @param compressedPublicKey the public key to validate
   * @param message the message to validate
   * @param compactSignature the signature to validate
   * @param curveType the curve type to validate
   * @throws OpenDIDVCException if any parameter is invalid
   */
  private static void validateInputs(
      byte[] compressedPublicKey,
      byte[] message,
      byte[] compactSignature,
      CurveType curveType)
      throws OpenDIDVCException {

    if (compressedPublicKey == null || compressedPublicKey.length != 33) {
      throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_INVALID_PUBLIC_KEY,
          "Compressed public key must be exactly 33 bytes, got: "
              + (compressedPublicKey == null ? "null" : compressedPublicKey.length));
    }

    if (message == null || message.length == 0) {
      throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_MESSAGE_REQUIRED);
    }

    if (compactSignature == null || compactSignature.length != COMPACT_SIGNATURE_LENGTH) {
      throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_SIGNATURE_VALUE_REQUIRED,
          "Compact signature must be exactly 65 bytes, got: "
              + (compactSignature == null ? "null" : compactSignature.length));
    }

    if (curveType == null) {
      throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_UNSUPPORTED_CURVE,
          "Curve type cannot be null");
    }

    if (curveType.isEdDSA()) {
      throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_UNSUPPORTED_CURVE,
          "EdDSA curves are not supported by ECDSA verifier: " + curveType.getDisplayName());
    }
  }

  /**
   * Decompresses a 33-byte compressed EC public key to 65 bytes (uncompressed format).
   *
   * <p>Compressed format: [0x02 or 0x03] + [32-byte X coordinate]
   * Uncompressed format: [0x04] + [32-byte X] + [32-byte Y]
   *
   * <p>The Y coordinate is recovered by:
   * <ol>
   *   <li>Computing Y² ≡ X³ + aX + b (mod p) using curve parameters
   *   <li>Computing Y = sqrt(Y²) mod p using Tonelli-Shanks algorithm
   *   <li>Selecting correct root based on compression prefix (0x02/0x03)
   * </ol>
   *
   * @param compressedPublicKey 33-byte compressed key with prefix
   * @param curveType the elliptic curve specification
   * @return 65-byte uncompressed public key with 0x04 prefix
   * @throws OpenDIDVCException if decompression fails
   */
  private static byte[] decompressPublicKey(byte[] compressedPublicKey, CurveType curveType)
      throws OpenDIDVCException {
    try {
      // Get curve parameters from BouncyCastle
      ECNamedCurveParameterSpec curveParams =
          ECNamedCurveTable.getParameterSpec(curveType.getBouncyCastleName());

      if (curveParams == null) {
        throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_UNSUPPORTED_CURVE,
            curveType.getBouncyCastleName());
      }

      // Decompress the public key point
      // The compressedPublicKey already has the 0x02/0x03 prefix that indicates compression
      ECPoint decompressedPoint = curveParams.getCurve().decodePoint(compressedPublicKey);

      // Return the point in uncompressed format (0x04 prefix + X + Y)
      return decompressedPoint.getEncoded(false);

    } catch (Exception e) {
      throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_KEY_COMPRESSION_FAILED, e);
    }
  }

  /**
   * Extracts a single coordinate (R or S) from the compact signature.
   *
   * <p>Each coordinate is 32 bytes for 256-bit curves.
   *
   * @param compactSignature 65-byte compact signature
   * @param offset starting offset (0 for R, 32 for S)
   * @return 32-byte coordinate value
   */
  private static byte[] extractCoordinate(byte[] compactSignature, int offset) {
    byte[] coordinate = new byte[COORDINATE_LENGTH];
    System.arraycopy(compactSignature, offset, coordinate, 0, COORDINATE_LENGTH);
    return coordinate;
  }

  /**
   * Encodes R and S values in DER format as required by Java's Signature class.
   *
   * <p>DER format: [0x30] [total-length] [0x02] [R-length] [R-value] [0x02] [S-length]
   * [S-value]
   *
   * <p>Each value may have a leading 0x00 byte if the high bit is set to maintain sign.
   *
   * @param rValue 32-byte R value from signature
   * @param sValue 32-byte S value from signature
   * @return DER-encoded signature
   */
  private static byte[] encodeDERSignature(byte[] rValue, byte[] sValue) {
    // Remove leading zeros and add padding byte if needed for sign bit
    byte[] rEncoded = encodeIntegerWithSign(rValue);
    byte[] sEncoded = encodeIntegerWithSign(sValue);

    // Build DER sequence: 0x30 [length] 0x02 [R-len] [R] 0x02 [S-len] [S]
    int sequenceLength = 2 + rEncoded.length + 2 + sEncoded.length;
    byte[] result = new byte[2 + sequenceLength];

    int index = 0;
    result[index++] = 0x30; // SEQUENCE tag
    result[index++] = (byte) sequenceLength;

    result[index++] = 0x02; // INTEGER tag
    result[index++] = (byte) rEncoded.length;
    System.arraycopy(rEncoded, 0, result, index, rEncoded.length);
    index += rEncoded.length;

    result[index++] = 0x02; // INTEGER tag
    result[index++] = (byte) sEncoded.length;
    System.arraycopy(sEncoded, 0, result, index, sEncoded.length);

    return result;
  }

  /**
   * Encodes an integer value, ensuring proper representation for DER format.
   *
   * <p>Removes leading zeros but preserves a leading 0x00 if the high bit is set
   * (to maintain positive sign interpretation).
   *
   * @param value the raw integer value (typically 32 bytes for 256-bit curves)
   * @return the DER-encoded integer value
   */
  private static byte[] encodeIntegerWithSign(byte[] value) {
    // Skip leading zeros
    int startIndex = 0;
    while (startIndex < value.length - 1 && value[startIndex] == 0) {
      startIndex++;
    }

    // If high bit is set, add leading 0x00 for positive sign
    if ((value[startIndex] & 0x80) != 0) {
      byte[] result = new byte[value.length - startIndex + 1];
      result[0] = 0x00;
      System.arraycopy(value, startIndex, result, 1, value.length - startIndex);
      return result;
    }

    // Otherwise, return the value without leading zeros
    return java.util.Arrays.copyOfRange(value, startIndex, value.length);
  }

  /**
   * Constructs a PublicKey object from uncompressed EC point coordinates.
   *
   * <p>The uncompressed key is in format: [0x04] + [32-byte X] + [32-byte Y]
   *
   * @param uncompressedPublicKey 65-byte uncompressed public key
   * @param curveType the elliptic curve specification
   * @return a PublicKey object ready for verification
   * @throws OpenDIDVCException if key construction fails
   */
  private static PublicKey constructPublicKeyFromUncompressed(
      byte[] uncompressedPublicKey, CurveType curveType)
      throws OpenDIDVCException {
    try {
      // Get curve parameters
      ECNamedCurveParameterSpec curveParams =
          ECNamedCurveTable.getParameterSpec(curveType.getBouncyCastleName());

      if (curveParams == null) {
        throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_UNSUPPORTED_CURVE,
            curveType.getBouncyCastleName());
      }

      // Decode the uncompressed point to get EC point
      ECPoint ecPoint = curveParams.getCurve().decodePoint(uncompressedPublicKey);

      // Create ECPublicKeySpec using BouncyCastle classes
      KeySpec keySpec = new ECPublicKeySpec(ecPoint, curveParams);

      // Generate PublicKey using KeyFactory
      KeyFactory keyFactory = KeyFactory.getInstance("EC", new BouncyCastleProvider());
      return keyFactory.generatePublic(keySpec);

    } catch (Exception e) {
      throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_INVALID_PUBLIC_KEY, e);
    }
  }

  /**
   * Pads a byte array to 32 bytes by prepending zeros if necessary.
   *
   * @param data the data to pad
   * @return a 32-byte array
   */
  private static byte[] padTo32Bytes(byte[] data) {
    if (data.length == 32) {
      return data;
    }
    if (data.length > 32) {
      // Truncate if too long (shouldn't happen for valid keys)
      byte[] result = new byte[32];
      System.arraycopy(data, data.length - 32, result, 0, 32);
      return result;
    }
    // Pad with leading zeros
    byte[] result = new byte[32];
    System.arraycopy(data, 0, result, 32 - data.length, data.length);
    return result;
  }

  /**
   * Performs the actual ECDSA signature verification using Java's Signature class.
   * The SHA-256 hashing is performed internally by the Signature algorithm.
   *
   * @param publicKey the EC public key
   * @param message the original message to verify
   * @param derSignature the DER-encoded ECDSA signature
   * @throws OpenDIDVCException if verification fails or the signature is invalid
   */
  private static void performEcdsaVerification(
      PublicKey publicKey,
      byte[] message,
      byte[] derSignature)
      throws OpenDIDVCException {
    try {
      Signature signature = Signature.getInstance(ECDSA_ALGORITHM, new BouncyCastleProvider());
      signature.initVerify(publicKey);
      signature.update(message);

      if (!signature.verify(derSignature)) {
        throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_SIGNATURE_VERIFICATION_FAILED,
            "signature is invalid");
      }

    } catch (OpenDIDVCException e) {
      throw e;
    } catch (Exception e) {
      throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_CRYPTO_ALGORITHM_NOT_AVAILABLE, e);
    }
  }
}
