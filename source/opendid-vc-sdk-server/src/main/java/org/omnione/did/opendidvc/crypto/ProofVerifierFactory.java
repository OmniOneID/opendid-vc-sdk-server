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

import java.security.PublicKey;
import java.util.HashMap;
import java.util.Map;
import org.omnione.did.opendidvc.crypto.impl.Secp256r1Verifier;
import org.omnione.did.opendidvc.exception.OpenDIDVCErrorCode;
import org.omnione.did.opendidvc.exception.OpenDIDVCException;

/**
 * Factory for creating ProofVerifier instances based on proof type.
 *
 * <p>This factory provides extensible support for multiple signature verification algorithms
 * and elliptic curves. It uses a registry pattern to manage different ProofVerifier implementations.
 *
 * <p><strong>Supported Verifiers:</strong>
 * <ul>
 *   <li>Secp256r1Signature2018 - ECDSA with NIST P-256 curve and SHA-256
 *   <li>(Future) Secp256k1Signature2018 - ECDSA with Bitcoin/Ethereum curve
 *   <li>(Future) Ed25519Signature2018 - EdDSA with Ed25519 curve
 *   <li>(Future) RsaSignature2018 - RSA with PKCS#1 v1.5 padding
 * </ul>
 *
 * <p><strong>Usage:</strong>
 * <pre>
 *   ProofVerifier verifier = ProofVerifierFactory.createVerifier("Secp256r1Signature2018", publicKey);
 *   boolean isValid = verifier.verify(message, signatureValue);
 * </pre>
 *
 * <p>To add a new verifier type at runtime:
 * <pre>
 *   ProofVerifierFactory.registerVerifier("NewType", MyVerifier::new);
 * </pre>
 *
 * @since 1.0.0
 * @see ProofVerifier
 * @see Secp256r1Verifier
 */
public class ProofVerifierFactory {

  /**
   * Functional interface for creating ProofVerifier instances.
   * Allows checked exceptions unlike standard Function interface.
   */
  @FunctionalInterface
  public interface VerifierConstructor {
    ProofVerifier create(PublicKey publicKey) throws OpenDIDVCException;
  }

  private static final Map<String, VerifierConstructor> VERIFIER_REGISTRY = new HashMap<>();

  static {
    // Register default verifiers
    registerVerifier("Secp256r1Signature2018", Secp256r1Verifier::new);

    // Future verifiers - uncomment when implementations are available:
    // registerVerifier("Secp256k1Signature2018", Secp256k1Verifier::new);
    // registerVerifier("Ed25519Signature2018", Ed25519Verifier::new);
    // registerVerifier("RsaSignature2018", RsaVerifier::new);
  }

  /**
   * Registers a new proof verifier for a specific proof type.
   * This method allows extensibility for adding new signature algorithms.
   *
   * @param proofType the proof type (e.g., "Secp256r1Signature2018")
   * @param verifierConstructor function that creates a ProofVerifier from a PublicKey
   */
  public static void registerVerifier(String proofType, VerifierConstructor verifierConstructor) {
    if (proofType == null || proofType.trim().isEmpty()) {
      throw new IllegalArgumentException("Proof type cannot be null or empty");
    }
    if (verifierConstructor == null) {
      throw new IllegalArgumentException("Verifier constructor cannot be null");
    }
    VERIFIER_REGISTRY.put(proofType, verifierConstructor);
  }

  /**
   * Creates a ProofVerifier instance for the given proof type and public key.
   *
   * @param proofType the proof type (e.g., "Secp256r1Signature2018")
   * @param publicKey the public key to use for verification
   * @return ProofVerifier instance
   * @throws OpenDIDVCException if the proof type is unsupported or verifier creation fails
   */
  public static ProofVerifier createVerifier(String proofType, PublicKey publicKey)
      throws OpenDIDVCException {
    if (proofType == null || proofType.trim().isEmpty()) {
      throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_PROOF_TYPE_REQUIRED);
    }

    if (publicKey == null) {
      throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_INVALID_PUBLIC_KEY,
          "Public key cannot be null");
    }

    VerifierConstructor constructor = VERIFIER_REGISTRY.get(proofType);
    if (constructor == null) {
      throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_UNSUPPORTED_PROOF_TYPE,
          proofType + ". Supported types: " + getSupportedTypes());
    }

    try {
      return constructor.create(publicKey);
    } catch (OpenDIDVCException e) {
      throw e;
    } catch (Exception e) {
      throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_VERIFIER_CREATION_FAILED,
          "proof type '" + proofType + "'", e);
    }
  }

  /**
   * Checks if a proof type is supported.
   *
   * @param proofType the proof type to check
   * @return true if supported, false otherwise
   */
  public static boolean isSupported(String proofType) {
    return proofType != null && VERIFIER_REGISTRY.containsKey(proofType);
  }

  /**
   * Gets all supported proof types.
   *
   * @return comma-separated list of supported proof types
   */
  public static String getSupportedTypes() {
    return String.join(", ", VERIFIER_REGISTRY.keySet());
  }

  /**
   * Unregisters a proof verifier (useful for testing).
   *
   * @param proofType the proof type to unregister
   * @return true if the verifier was removed, false if it wasn't registered
   */
  public static boolean unregisterVerifier(String proofType) {
    return VERIFIER_REGISTRY.remove(proofType) != null;
  }
}
