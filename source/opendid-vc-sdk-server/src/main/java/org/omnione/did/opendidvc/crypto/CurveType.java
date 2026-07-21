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

package org.omnione.did.opendidvc.crypto;

/**
 * Enumeration of cryptographic elliptic curves supported for signature verification.
 * Each curve specifies the BouncyCastle curve name, key size, and associated proof type.
 *
 * @since 1.0.0
 */
public enum CurveType {
  /**
   * NIST P-256 (secp256r1) - 256-bit elliptic curve used with ECDSA.
   * Defined in FIPS 186-4.
   * Proof Type: Secp256r1Signature2018
   */
  SECP256R1(
      "secp256r1",
      "P-256",
      256,
      "Secp256r1Signature2018",
      false),

  /**
   * secp256k1 - 256-bit elliptic curve used in Bitcoin and Ethereum.
   * Proof Type: Secp256k1Signature2018
   * Note: Not yet implemented in this version
   */
  SECP256K1(
      "secp256k1",
      "P-256K",
      256,
      "Secp256k1Signature2018",
      false),

  /**
   * Ed25519 - Edwards curve used for EdDSA signatures.
   * 256-bit Edwards curve with Curve25519 underlying group.
   * Proof Type: Ed25519Signature2018
   * Note: Not yet implemented in this version
   */
  ED25519(
      "Ed25519",
      "Ed25519",
      256,
      "Ed25519Signature2018",
      true);

  /**
   * BouncyCastle standard name for this curve.
   * Used to fetch curve parameters from BouncyCastle ECNamedCurveTable.
   */
  private final String bouncyCastleName;

  /**
   * Display name for this curve (e.g., "P-256" for NIST naming).
   */
  private final String displayName;

  /**
   * Key size in bits (typically 256).
   */
  private final int keySizeInBits;

  /**
   * W3C/Linked Data Proof type identifier for this curve.
   * Used in VC/VP proof structures.
   */
  private final String proofType;

  /**
   * Flag indicating if this is an Edwards-curve (EdDSA) signature scheme.
   * True for Ed25519, false for ECDSA curves (Secp256r1, Secp256k1).
   */
  private final boolean isEdDSA;

  /**
   * Creates a CurveType with full specification.
   *
   * @param bouncyCastleName the BouncyCastle standard curve name
   * @param displayName the human-readable curve name
   * @param keySizeInBits the key size in bits
   * @param proofType the W3C Linked Data proof type
   * @param isEdDSA whether this is an EdDSA curve
   */
  CurveType(
      String bouncyCastleName,
      String displayName,
      int keySizeInBits,
      String proofType,
      boolean isEdDSA) {
    this.bouncyCastleName = bouncyCastleName;
    this.displayName = displayName;
    this.keySizeInBits = keySizeInBits;
    this.proofType = proofType;
    this.isEdDSA = isEdDSA;
  }

  /**
   * Gets the BouncyCastle standard name for this curve.
   * Used to fetch curve parameters from BouncyCastle's ECNamedCurveTable.
   *
   * @return the BouncyCastle curve name
   */
  public String getBouncyCastleName() {
    return bouncyCastleName;
  }

  /**
   * Gets the human-readable display name for this curve.
   *
   * @return the display name (e.g., "P-256" for NIST curves)
   */
  public String getDisplayName() {
    return displayName;
  }

  /**
   * Gets the key size in bits.
   *
   * @return the key size in bits
   */
  public int getKeySizeInBits() {
    return keySizeInBits;
  }

  /**
   * Gets the W3C Linked Data proof type for this curve.
   * This is used in the VC/VP proof structure to identify which curve was used.
   *
   * @return the proof type identifier
   */
  public String getProofType() {
    return proofType;
  }

  /**
   * Checks if this curve uses Edwards-curve cryptography (EdDSA).
   * Returns true for Ed25519, false for ECDSA curves like Secp256r1 and Secp256k1.
   *
   * @return true if this is an EdDSA curve, false otherwise
   */
  public boolean isEdDSA() {
    return isEdDSA;
  }

  /**
   * Finds a CurveType by its proof type identifier.
   * Useful for resolving which curve was used based on VC/VP proof type.
   *
   * @param proofType the W3C proof type identifier
   * @return the matching CurveType, or null if not found
   */
  public static CurveType fromProofType(String proofType) {
    if (proofType == null) {
      return null;
    }
    for (CurveType curveType : values()) {
      if (curveType.proofType.equals(proofType)) {
        return curveType;
      }
    }
    return null;
  }

  /**
   * Finds a CurveType by BouncyCastle curve name.
   * Useful for constructing a CurveType from a public key's curve.
   *
   * @param bouncyCastleName the BouncyCastle curve name
   * @return the matching CurveType, or null if not found
   */
  public static CurveType fromBouncyCastleName(String bouncyCastleName) {
    if (bouncyCastleName == null) {
      return null;
    }
    for (CurveType curveType : values()) {
      if (curveType.bouncyCastleName.equalsIgnoreCase(bouncyCastleName)) {
        return curveType;
      }
    }
    return null;
  }
}
