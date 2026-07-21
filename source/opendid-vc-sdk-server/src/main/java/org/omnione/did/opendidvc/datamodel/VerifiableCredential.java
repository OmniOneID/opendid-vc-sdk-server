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

package org.omnione.did.opendidvc.datamodel;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.List;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * Represents a W3C Verifiable Credential in OpenDID format.
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@JsonInclude(JsonInclude.Include.NON_NULL)
public class VerifiableCredential {

  /**
   * JSON-LD context.
   */
  @JsonProperty("@context")
  private List<String> context;

  /**
   * Credential identifier (UUID).
   */
  @JsonProperty("id")
  private String id;

  /**
   * Credential types (must include "VerifiableCredential").
   */
  @JsonProperty("type")
  private List<String> type;

  /**
   * Issuer information.
   */
  @JsonProperty("issuer")
  private Issuer issuer;

  /**
   * Issuance timestamp in ISO 8601 format.
   */
  @JsonProperty("issuanceDate")
  private String issuanceDate;

  /**
   * Valid from timestamp in ISO 8601 format.
   */
  @JsonProperty("validFrom")
  private String validFrom;

  /**
   * Valid until timestamp in ISO 8601 format.
   */
  @JsonProperty("validUntil")
  private String validUntil;

  /**
   * Credential schema reference.
   */
  @JsonProperty("credentialSchema")
  private CredentialSchema credentialSchema;

  /**
   * Subject of the credential.
   */
  @JsonProperty("credentialSubject")
  private CredentialSubject credentialSubject;

  /**
   * Evidence for credential issuance.
   */
  @JsonProperty("evidence")
  private List<Evidence> evidence;

  /**
   * Encoding (e.g., "UTF-8").
   */
  @JsonProperty("encoding")
  private String encoding;

  /**
   * Format version (e.g., "1.0").
   */
  @JsonProperty("formatVersion")
  private String formatVersion;

  /**
   * Language code (e.g., "ko").
   */
  @JsonProperty("language")
  private String language;

  /**
   * Cryptographic proof (issuer's signature).
   */
  @JsonProperty("proof")
  private Proof proof;
}
