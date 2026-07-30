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

package org.omnione.did.opendidvc.core.verifier;

import com.fasterxml.jackson.annotation.JsonInclude.Include;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;
import lombok.extern.slf4j.Slf4j;
import org.omnione.did.opendidvc.core.validator.OpenDIDVCValidator;
import org.omnione.did.opendidvc.crypto.ProofVerifier;
import org.omnione.did.opendidvc.crypto.impl.Secp256r1Verifier;
import org.omnione.did.opendidvc.datamodel.Claim;
import org.omnione.did.opendidvc.datamodel.Proof;
import org.omnione.did.opendidvc.datamodel.VerifiableCredential;
import org.omnione.did.opendidvc.datamodel.VerifiablePresentation;
import org.omnione.did.opendidvc.exception.OpenDIDVCErrorCode;
import org.omnione.did.opendidvc.exception.OpenDIDVCException;

/**
 * Core verifier for OpenDID Verifiable Presentation and Credential.
 * Performs both structural validation and cryptographic signature verification.
 */
@Slf4j
public class OpenDIDVCVerifier {

  private static final ObjectMapper OBJECT_MAPPER = initializeObjectMapper();

  private static ObjectMapper initializeObjectMapper() {
    ObjectMapper mapper = new ObjectMapper();
    mapper.setSerializationInclusion(Include.NON_NULL);
    mapper.configure(SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS, true);
    return mapper;
  }

  private final OpenDIDVCValidator validator = new OpenDIDVCValidator();

  private final PublicKey holderPublicKey;
  private final PublicKey issuerPublicKey;

  /**
   * Creates an OpenDIDVCVerifier with holder and issuer public keys.
   *
   * @param holderPublicKey the holder's public key for VP proof verification
   * @param issuerPublicKey the issuer's public key for VC proof verification
   */
  public OpenDIDVCVerifier(PublicKey holderPublicKey, PublicKey issuerPublicKey) {
    if (holderPublicKey == null) {
      throw new IllegalArgumentException("Holder public key cannot be null");
    }
    if (issuerPublicKey == null) {
      throw new IllegalArgumentException("Issuer public key cannot be null");
    }
    this.holderPublicKey = holderPublicKey;
    this.issuerPublicKey = issuerPublicKey;
  }

  /**
   * Verifies a Verifiable Presentation with the given nonce and domain.
   *
   * @param vp the Verifiable Presentation to verify
   * @param expectedNonce the expected nonce (from verifier)
   * @param expectedDomain the expected domain (clientId/redirect_uri)
   * @return VerificationResult containing verification details
   * @throws OpenDIDVCException if verification fails
   */
  public VerificationResult verify(VerifiablePresentation vp, String expectedNonce,
      String expectedDomain) throws OpenDIDVCException {

    Map<String, Object> details = new LinkedHashMap<>();

    // Step 1: Structural validation
    OpenDIDVCValidator.ValidationResult structureResult = validator.validateVerifiablePresentation(
        vp);
    if (!structureResult.isValid()) {
      throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_VP_VERIFICATION_FAILED,
          "VP structure validation failed: " + structureResult.getErrors());
    }
    details.put("structureValid", true);

    // Step 2: Verify VP proof challenge matches expected nonce
    if (expectedNonce != null) {
      String challenge = vp.getProof().getChallenge();
      if (challenge == null || !challenge.equals(expectedNonce)) {
        throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_VP_NONCE_MISMATCH,
            "Expected: " + expectedNonce + ", Got: " + challenge);
      }
      details.put("nonceMatched", true);
    }

    // Step 3: Verify VP proof domain matches expected domain
    if (expectedDomain != null) {
      String domain = vp.getProof().getDomain();
      if (domain == null) {
        throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_VP_DOMAIN_MISMATCH,
            "VP proof domain is missing");
      }

      if (!domain.equals(expectedDomain)) {
        throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_VP_DOMAIN_MISMATCH,
            "Expected: " + expectedDomain + ", Got: " + domain);
      }
      details.put("domainMatched", true);
    }

    // Step 4: Verify VP proof signature (holder's signature)
    verifyProof(vp, vp.getProof(), holderPublicKey);
    details.put("vpSignatureValid", true);

    // Step 5: Verify each VC proof signature (issuer's signature)
    if (vp.getVerifiableCredential() != null) {
      for (int i = 0; i < vp.getVerifiableCredential().size(); i++) {
        VerifiableCredential vc = vp.getVerifiableCredential().get(i);
        Proof proof = vc.getProof();
        boolean hasProofValue = proof.getProofValue() != null && !proof.getProofValue().isEmpty();
        if (hasProofValue) {
          verifyProof(vc, proof, issuerPublicKey);
        } else {
          verifyClaimLevelProofs(vc, issuerPublicKey);
        }
      }
      details.put("vcSignatureValid", true);
      details.put("verifiedVcCount", vp.getVerifiableCredential().size());
    }

    return new VerificationResult(true, details);
  }

  /**
   * Verifies a cryptographic proof for a given document.
   *
   * @param document the document (VP or VC) to verify
   * @param proof the proof to verify
   * @param publicKey the public key to use for verification
   * @throws OpenDIDVCException if proof verification fails
   */
  private void verifyProof(Object document, Proof proof, PublicKey publicKey)
      throws OpenDIDVCException {
    if (proof == null) {
      throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_PROOF_REQUIRED);
    }

    // Create canonical message for signature verification
    // Remove the proof field to get the original unsigned document
    byte[] message = createCanonicalMessage(document);

    // Get the appropriate verifier based on proof type
    ProofVerifier verifier = getProofVerifier(proof.getType(), publicKey);

    // Verify the signature
    boolean isValid = verifier.verify(message, proof.getProofValue());

    if (!isValid) {
      throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_PROOF_SIGNATURE_VERIFICATION_FAILED,
          "type: " + proof.getType());
    }
  }

  /**
   * Verifies a VC's per-claim proofValueList (selective disclosure signatures).
   *
   * <p>Each claims[i] was signed independently at issuance time against a VC payload
   * containing only that single claim (mirroring did-core-sdk-server's
   * VpManager.verifyIssuerSignature() claim-level path). We reconstruct the same
   * single-claim payload here and verify proofValueList[i] against it.
   */
  private void verifyClaimLevelProofs(VerifiableCredential vc, PublicKey publicKey)
      throws OpenDIDVCException {
    List<String> proofValueList = vc.getProof().getProofValueList();
    List<Claim> claimList = vc.getCredentialSubject() != null
        ? vc.getCredentialSubject().getClaims() : null;

    if (claimList == null || claimList.isEmpty()) {
      throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_PROOF_REQUIRED,
          "VC has proofValueList but no claims to verify against");
    }
    if (proofValueList.size() != claimList.size()) {
      throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_PROOF_VALUE_LIST_SIZE_MISMATCH,
          "claims=" + claimList.size() + ", proofValueList=" + proofValueList.size());
    }

    ProofVerifier verifier = getProofVerifier(vc.getProof().getType(), publicKey);

    for (int i = 0; i < claimList.size(); i++) {
      VerifiableCredential singleClaimVc = cloneVcWithSingleClaim(vc, claimList.get(i));
      byte[] message = createCanonicalMessage(singleClaimVc);

      boolean isValid = verifier.verify(message, proofValueList.get(i));
      if (!isValid) {
        throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_PROOF_SIGNATURE_VERIFICATION_FAILED,
            "claim=" + claimList.get(i).getCode());
      }
    }
  }

  /**
   * Clones a VC via JSON round-trip and reduces credentialSubject.claims to a single claim,
   * matching the per-claim signing payload used at issuance time.
   */
  private VerifiableCredential cloneVcWithSingleClaim(VerifiableCredential vc, Claim claim)
      throws OpenDIDVCException {
    try {
      String json = OBJECT_MAPPER.writeValueAsString(vc);
      VerifiableCredential cloned = OBJECT_MAPPER.readValue(json, VerifiableCredential.class);
      cloned.getCredentialSubject().setClaims(List.of(claim));
      return cloned;
    } catch (JsonProcessingException e) {
      throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_CANONICALIZATION_FAILED, e);
    }
  }

  /**
   * Creates a canonical message for signature verification.
   * This removes only the proofValue from proof field (keeps proof structure but removes the signature value).
   * Uses serializeAndSort() method matching JsonUtil.serializeAndSort() from core-sdk.
   * This matches the original signing process: proof is generated without proofValue, then signed, then proofValue is added.
   */
  private byte[] createCanonicalMessage(Object document) throws OpenDIDVCException {
    try {
      // 1. Clone document to original type (preserve type information)
      String json = OBJECT_MAPPER.writeValueAsString(document);
      Object cloned;

      if (document instanceof VerifiablePresentation) {
        cloned = OBJECT_MAPPER.readValue(json, VerifiablePresentation.class);
        VerifiablePresentation vp = (VerifiablePresentation) cloned;
        if (vp.getProof() != null) {
          vp.getProof().setProofValue(null);  // Remove only proofValue
        }
      } else if (document instanceof VerifiableCredential) {
        cloned = OBJECT_MAPPER.readValue(json, VerifiableCredential.class);
        VerifiableCredential vc = (VerifiableCredential) cloned;
        if (vc.getProof() != null) {
          vc.getProof().setProofValue(null);  // Remove only proofValue
          // Remove proofValueList too: at issuance time, the per-claim signatures didn't
          // exist yet when each claim's own signing payload was canonicalized.
          vc.getProof().setProofValueList(null);
        }
      } else {
        throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_UNKNOWN_DOCUMENT_TYPE,
            document.getClass().getName());
      }

      // 2. Serialize and sort using canonical JSON approach (matching JsonUtil.serializeAndSort())
      String canonicalJson = serializeAndSort(cloned);

      return canonicalJson.getBytes(StandardCharsets.UTF_8);

    } catch (JsonProcessingException e) {
      throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_CANONICALIZATION_FAILED, e);
    }
  }

  /**
   * Serializes an object to JSON with sorted keys (matching JsonUtil.serializeAndSort()).
   * This ensures consistent canonical JSON representation for signature verification.
   */
  private String serializeAndSort(Object obj) throws JsonProcessingException {
    String jsonString = OBJECT_MAPPER.writeValueAsString(obj);
    JsonNode node = OBJECT_MAPPER.readTree(jsonString);
    JsonNode sortedNode = sortJsonNode(node);
    String sortedJsonString = OBJECT_MAPPER.writeValueAsString(sortedNode);
    return removeEscapeCharactersExceptValues(sortedJsonString);
  }

  /**
   * Recursively sorts JSON nodes by key (for objects) and recursively processes arrays.
   */
  private JsonNode sortJsonNode(JsonNode node) {
    if (node.isObject()) {
      ObjectNode sortedNode = OBJECT_MAPPER.createObjectNode();
      Iterator<Map.Entry<String, JsonNode>> fields = node.fields();
      Map<String, JsonNode> sortedMap = new TreeMap<>();

      while (fields.hasNext()) {
        Map.Entry<String, JsonNode> field = fields.next();
        sortedMap.put(field.getKey(), sortJsonNode(field.getValue()));
      }

      Objects.requireNonNull(sortedNode);
      sortedMap.forEach(sortedNode::set);
      return sortedNode;
    } else if (!node.isArray()) {
      return node;
    } else {
      ArrayNode sortedArrayNode = OBJECT_MAPPER.createArrayNode();
      for (JsonNode item : node) {
        sortedArrayNode.add(sortJsonNode(item));
      }
      return sortedArrayNode;
    }
  }

  /**
   * Removes escape characters except those within string values.
   * This matches the removeEscapeCharactersExceptValues() from JsonUtil.
   */
  private String removeEscapeCharactersExceptValues(String jsonString) {
    StringBuilder result = new StringBuilder();
    boolean inValue = false;

    for (int i = 0; i < jsonString.length(); ++i) {
      char currentChar = jsonString.charAt(i);
      if (currentChar == '"') {
        inValue = !inValue;
      }

      if (currentChar == '\\' && i + 1 < jsonString.length()) {
        char nextChar = jsonString.charAt(i + 1);
        if (!inValue && (nextChar == '"' || nextChar == '/')) {
          continue;
        }
      }

      result.append(currentChar);
    }

    return result.toString();
  }

  /**
   * Gets the appropriate proof verifier based on proof type.
   * Uses ProofVerifierFactory for extensibility.
   */
  private ProofVerifier getProofVerifier(String proofType, PublicKey publicKey)
      throws OpenDIDVCException {
    return org.omnione.did.opendidvc.crypto.ProofVerifierFactory.createVerifier(proofType,
        publicKey);
  }

  /**
   * Result of VP/VC verification.
   */
  public static class VerificationResult {

    private final boolean valid;
    private final Map<String, Object> details;

    public VerificationResult(boolean valid, Map<String, Object> details) {
      this.valid = valid;
      this.details = new LinkedHashMap<>(details);
    }

    public boolean isValid() {
      return valid;
    }

    public Map<String, Object> getDetails() {
      return details;
    }

    @Override
    public String toString() {
      return "VerificationResult{" +
          "valid=" + valid +
          ", details=" + details +
          '}';
    }
  }
}
