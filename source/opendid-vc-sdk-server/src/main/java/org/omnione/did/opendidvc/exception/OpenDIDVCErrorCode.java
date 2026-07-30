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

package org.omnione.did.opendidvc.exception;

/**
 * Error codes for the OpenDID VC SDK module.
 *
 * Code format: SSDKOVC + [category 2-digit] + [detail 3-digit]
 *   - 01: VP/VC Verification
 *   - 02: Proof / Signature Verification
 *   - 03: Cryptographic / Key Operations
 *   - 04: Data / Utility
 *   - 99: General
 */
public enum OpenDIDVCErrorCode implements OpenDIDVCErrorCodeInterface {

  // Base
  ERR_CODE_OPENDIDVC_BASE("SSDKOVC", ""),

  // ========================================================================================
  // VP/VC Verification (01)
  // ========================================================================================
  ERR_CODE_VERIFICATION_BASE(ERR_CODE_OPENDIDVC_BASE, "01", ""),
  ERR_CODE_VP_VERIFICATION_FAILED(ERR_CODE_VERIFICATION_BASE, "000", "VP verification failed"),
  ERR_CODE_VP_NONCE_MISMATCH(ERR_CODE_VERIFICATION_BASE, "001", "VP proof challenge (nonce) does not match the expected value"),
  ERR_CODE_VP_DOMAIN_MISMATCH(ERR_CODE_VERIFICATION_BASE, "002", "VP proof domain is missing or does not match the expected value"),
  ERR_CODE_PROOF_REQUIRED(ERR_CODE_VERIFICATION_BASE, "003", "Proof is required on the VC or VP"),
  ERR_CODE_PROOF_SIGNATURE_VERIFICATION_FAILED(ERR_CODE_VERIFICATION_BASE, "004", "Proof signature verification failed"),
  ERR_CODE_UNKNOWN_DOCUMENT_TYPE(ERR_CODE_VERIFICATION_BASE, "005", "Unknown document type for canonicalization"),
  ERR_CODE_CANONICALIZATION_FAILED(ERR_CODE_VERIFICATION_BASE, "006", "Failed to create canonical message for signature verification"),
  ERR_CODE_PROOF_VALUE_LIST_SIZE_MISMATCH(ERR_CODE_VERIFICATION_BASE, "007", "proofValueList size does not match credentialSubject.claims size"),

  // ========================================================================================
  // Proof / Signature Verification (02)
  // ========================================================================================
  ERR_CODE_PROOF_BASE(ERR_CODE_OPENDIDVC_BASE, "02", ""),
  ERR_CODE_UNSUPPORTED_PROOF_TYPE(ERR_CODE_PROOF_BASE, "000", "Unsupported proof type"),
  ERR_CODE_PROOF_TYPE_REQUIRED(ERR_CODE_PROOF_BASE, "001", "Proof type cannot be null or empty"),
  ERR_CODE_VERIFIER_CREATION_FAILED(ERR_CODE_PROOF_BASE, "002", "Failed to create a proof verifier for the given proof type"),
  ERR_CODE_MESSAGE_REQUIRED(ERR_CODE_PROOF_BASE, "003", "Message to verify cannot be null or empty"),
  ERR_CODE_SIGNATURE_VALUE_REQUIRED(ERR_CODE_PROOF_BASE, "004", "Signature value cannot be null or empty"),
  ERR_CODE_SIGNATURE_DECODE_FAILED(ERR_CODE_PROOF_BASE, "005", "Failed to decode signature value"),
  ERR_CODE_SIGNATURE_VERIFICATION_FAILED(ERR_CODE_PROOF_BASE, "006", "Cryptographic signature verification failed"),

  // ========================================================================================
  // Cryptographic / Key Operations (03)
  // ========================================================================================
  ERR_CODE_CRYPTO_BASE(ERR_CODE_OPENDIDVC_BASE, "03", ""),
  ERR_CODE_INVALID_PUBLIC_KEY(ERR_CODE_CRYPTO_BASE, "000", "Invalid or unsupported public key"),
  ERR_CODE_KEY_COMPRESSION_FAILED(ERR_CODE_CRYPTO_BASE, "001", "Failed to compress or decompress the EC public key"),
  ERR_CODE_HASH_OPERATION_FAILED(ERR_CODE_CRYPTO_BASE, "002", "Failed to hash data"),
  ERR_CODE_UNSUPPORTED_CURVE(ERR_CODE_CRYPTO_BASE, "003", "Unsupported or missing elliptic curve"),
  ERR_CODE_CRYPTO_ALGORITHM_NOT_AVAILABLE(ERR_CODE_CRYPTO_BASE, "004", "Cryptographic algorithm not available"),

  // ========================================================================================
  // Data / Utility (04)
  // ========================================================================================
  ERR_CODE_DATA_BASE(ERR_CODE_OPENDIDVC_BASE, "04", ""),
  ERR_CODE_DATETIME_STRING_REQUIRED(ERR_CODE_DATA_BASE, "000", "Date-time string cannot be null or empty"),
  ERR_CODE_DATETIME_PARSE_FAILED(ERR_CODE_DATA_BASE, "001", "Failed to parse date-time string"),
  ERR_CODE_JSON_STRING_REQUIRED(ERR_CODE_DATA_BASE, "002", "JSON string cannot be null or empty"),
  ERR_CODE_JSON_PARSE_FAILED(ERR_CODE_DATA_BASE, "003", "Failed to parse JSON"),
  ERR_CODE_JSON_SERIALIZATION_FAILED(ERR_CODE_DATA_BASE, "004", "Failed to convert object to JSON"),

  // ========================================================================================
  // General (99)
  // ========================================================================================
  ERR_CODE_GENERAL_BASE(ERR_CODE_OPENDIDVC_BASE, "99", ""),
  ERR_CODE_GENERAL_INVALID_PARAMETER(ERR_CODE_GENERAL_BASE, "000", "Invalid parameter"),
  ERR_CODE_GENERAL_NULL_PARAMETER(ERR_CODE_GENERAL_BASE, "001", "Parameter cannot be null"),
  ERR_CODE_GENERAL_UNEXPECTED_ERROR(ERR_CODE_GENERAL_BASE, "999", "Unexpected error occurred"),
  ;

  private final String code;
  private final String msg;

  OpenDIDVCErrorCode(String code, String msg) {
    this.code = code;
    this.msg = msg;
  }

  OpenDIDVCErrorCode(OpenDIDVCErrorCode baseCode, String subCode, String msg) {
    this.code = baseCode.getCode() + subCode;
    this.msg = msg;
  }

  @Override
  public String getCode() {
    return code;
  }

  @Override
  public String getMsg() {
    return msg;
  }

  /**
   * Finds an error code by its code string.
   *
   * @param code the code string to search for
   * @return the matching OpenDIDVCErrorCode
   * @throws OpenDIDVCException if no matching code is found
   */
  public static OpenDIDVCErrorCode getByCode(String code) throws OpenDIDVCException {
    for (OpenDIDVCErrorCode errorCode : OpenDIDVCErrorCode.values()) {
      if (errorCode.getCode().equals(code)) {
        return errorCode;
      }
    }
    throw new OpenDIDVCException(ERR_CODE_GENERAL_INVALID_PARAMETER, "Unknown error code: " + code);
  }
}
