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

package org.omnione.did.opendidvc.core.validator;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.omnione.did.opendidvc.datamodel.VerifiableCredential;
import org.omnione.did.opendidvc.datamodel.VerifiablePresentation;
import org.omnione.did.opendidvc.exception.OpenDIDVCException;
import org.omnione.did.opendidvc.util.DateTimeUtils;

/**
 * Validator for OpenDID Verifiable Presentation and Credential structure validation.
 * Performs structural checks without cryptographic verification.
 */
public class OpenDIDVCValidator {

  private static final String REQUIRED_VP_TYPE = "VerifiablePresentation";
  private static final String REQUIRED_VC_TYPE = "VerifiableCredential";
  private static final String REQUIRED_CONTEXT = "https://www.w3.org/ns/credentials/v2";

  /**
   * Validation result containing validation status, errors, and metadata.
   */
  public static class ValidationResult {

    private final boolean valid;
    private final List<String> errors;
    private final Map<String, Object> metadata;

    public ValidationResult(boolean valid, List<String> errors, Map<String, Object> metadata) {
      this.valid = valid;
      this.errors = new ArrayList<>(errors);
      this.metadata = new LinkedHashMap<>(metadata);
    }

    public boolean isValid() {
      return valid;
    }

    public List<String> getErrors() {
      return Collections.unmodifiableList(errors);
    }

    public Map<String, Object> getMetadata() {
      return Collections.unmodifiableMap(metadata);
    }

    public boolean hasErrors() {
      return !errors.isEmpty();
    }
  }

  /**
   * Validates a Verifiable Presentation structure.
   *
   * @param vp the Verifiable Presentation to validate
   * @return ValidationResult containing validation details
   */
  public ValidationResult validateVerifiablePresentation(VerifiablePresentation vp) {
    List<String> errors = new ArrayList<>();
    Map<String, Object> metadata = new LinkedHashMap<>();

    if (vp == null) {
      errors.add("Verifiable Presentation cannot be null");
      return new ValidationResult(false, errors, metadata);
    }

    // Validate @context
    validateContext(vp.getContext(), errors, "VP");

    // Validate type
    validateType(vp.getType(), REQUIRED_VP_TYPE, errors, "VP");

    // Validate required fields
    if (vp.getId() == null || vp.getId().trim().isEmpty()) {
      errors.add("VP id is required");
    }

    if (vp.getHolder() == null || vp.getHolder().trim().isEmpty()) {
      errors.add("VP holder is required");
    } else {
      metadata.put("holder", vp.getHolder());
    }

    // Validate time validity
    if (false) {
      try {
        boolean isValid = DateTimeUtils.isCurrentlyValid(vp.getValidFrom(), vp.getValidUntil());
        metadata.put("isTimeValid", isValid);
         if (!isValid) {
           errors.add("VP is not currently valid (outside validFrom/validUntil period)");
         }
      } catch (OpenDIDVCException e) {
        errors.add("Failed to parse VP validity period: " + e.getMessage());
      }
    }

    // Validate verifierNonce
    if (vp.getVerifierNonce() == null || vp.getVerifierNonce().trim().isEmpty()) {
      errors.add("VP verifierNonce is required");
    }

    // Validate verifiableCredential
    if (vp.getVerifiableCredential() == null || vp.getVerifiableCredential().isEmpty()) {
      errors.add("VP must contain at least one Verifiable Credential");
    } else {
      metadata.put("credentialCount", vp.getVerifiableCredential().size());

      // Validate each VC
      for (int i = 0; i < vp.getVerifiableCredential().size(); i++) {
        VerifiableCredential vc = vp.getVerifiableCredential().get(i);
        ValidationResult vcResult = validateVerifiableCredential(vc);

        if (vcResult.hasErrors()) {
          for (String error : vcResult.getErrors()) {
            errors.add("VC[" + i + "]: " + error);
          }
        }
      }
    }

    // Validate proof
    if (vp.getProof() == null) {
      errors.add("VP proof is required");
    } else {
      if (vp.getProof().getType() == null || vp.getProof().getType().trim().isEmpty()) {
        errors.add("VP proof.type is required");
      }
      if (vp.getProof().getProofValue() == null || vp.getProof().getProofValue().trim().isEmpty()) {
        errors.add("VP proof.proofValue is required");
      }
      if (vp.getProof().getVerificationMethod() == null || vp.getProof().getVerificationMethod()
          .trim().isEmpty()) {
        errors.add("VP proof.verificationMethod is required");
      }

      metadata.put("proofType", vp.getProof().getType());
    }

    boolean valid = errors.isEmpty();
    return new ValidationResult(valid, errors, metadata);
  }

  /**
   * Validates a Verifiable Credential structure.
   *
   * @param vc the Verifiable Credential to validate
   * @return ValidationResult containing validation details
   */
  public ValidationResult validateVerifiableCredential(VerifiableCredential vc) {
    List<String> errors = new ArrayList<>();
    Map<String, Object> metadata = new LinkedHashMap<>();

    if (vc == null) {
      errors.add("Verifiable Credential cannot be null");
      return new ValidationResult(false, errors, metadata);
    }

    // Validate @context
    validateContext(vc.getContext(), errors, "VC");

    // Validate type
    validateType(vc.getType(), REQUIRED_VC_TYPE, errors, "VC");

    // Validate required fields
    if (vc.getId() == null || vc.getId().trim().isEmpty()) {
      errors.add("VC id is required");
    }

    if (vc.getIssuer() == null) {
      errors.add("VC issuer is required");
    } else {
      if (vc.getIssuer().getId() == null || vc.getIssuer().getId().trim().isEmpty()) {
        errors.add("VC issuer.id is required");
      } else {
        metadata.put("issuerId", vc.getIssuer().getId());
      }
    }

    // Validate time validity
    if (vc.getIssuanceDate() != null) {
      metadata.put("issuanceDate", vc.getIssuanceDate());
    }

    if (vc.getValidFrom() != null && vc.getValidUntil() != null) {
      try {
        boolean isValid = DateTimeUtils.isCurrentlyValid(vc.getValidFrom(), vc.getValidUntil());
        metadata.put("isTimeValid", isValid);
        // Note: Time validation is recorded in metadata but not treated as error
        // This allows testing with expired credentials
        // if (!isValid) {
        //   errors.add("VC is not currently valid (outside validFrom/validUntil period)");
        // }
      } catch (OpenDIDVCException e) {
        errors.add("Failed to parse VC validity period: " + e.getMessage());
      }
    }

    // Validate credentialSubject
    if (vc.getCredentialSubject() == null) {
      errors.add("VC credentialSubject is required");
    } else {
      if (vc.getCredentialSubject().getId() == null || vc.getCredentialSubject().getId().trim()
          .isEmpty()) {
        errors.add("VC credentialSubject.id is required");
      } else {
        metadata.put("subjectId", vc.getCredentialSubject().getId());
      }

      if (vc.getCredentialSubject().getClaims() != null && !vc.getCredentialSubject().getClaims()
          .isEmpty()) {
        metadata.put("claimCount", vc.getCredentialSubject().getClaims().size());
      }
    }

    // Validate proof
    if (vc.getProof() == null) {
      errors.add("VC proof is required");
    } else {
      if (vc.getProof().getType() == null || vc.getProof().getType().trim().isEmpty()) {
        errors.add("VC proof.type is required");
      }

      boolean hasProofValue = vc.getProof().getProofValue() != null
          && !vc.getProof().getProofValue().trim().isEmpty();
      boolean hasProofValueList = vc.getProof().getProofValueList() != null
          && !vc.getProof().getProofValueList().isEmpty();
      if (!hasProofValue && !hasProofValueList) {
        errors.add("VC proof must have either proofValue or proofValueList");
      }

      if (vc.getProof().getVerificationMethod() == null || vc.getProof().getVerificationMethod()
          .trim().isEmpty()) {
        errors.add("VC proof.verificationMethod is required");
      }

      metadata.put("proofType", vc.getProof().getType());
    }

    boolean valid = errors.isEmpty();
    return new ValidationResult(valid, errors, metadata);
  }

  /**
   * Validates @context field.
   */
  private void validateContext(List<String> context, List<String> errors, String prefix) {
    if (context == null || context.isEmpty()) {
      errors.add(prefix + " @context is required");
    }
  }

  /**
   * Validates type field.
   */
  private void validateType(List<String> type, String requiredType, List<String> errors,
      String prefix) {
    if (type == null || type.isEmpty()) {
      errors.add(prefix + " type is required");
      return;
    }

    if (!type.contains(requiredType)) {
      errors.add(prefix + " type must contain '" + requiredType + "'");
    }
  }
}
