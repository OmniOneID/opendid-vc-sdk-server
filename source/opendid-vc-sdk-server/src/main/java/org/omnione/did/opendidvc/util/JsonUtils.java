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

package org.omnione.did.opendidvc.util;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import java.util.Map;
import org.omnione.did.opendidvc.exception.OpenDIDVCErrorCode;
import org.omnione.did.opendidvc.exception.OpenDIDVCException;

/**
 * Utility class for JSON parsing and serialization.
 */
public class JsonUtils {

  private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper()
      .configure(SerializationFeature.INDENT_OUTPUT, false);

  /**
   * Parses a JSON string into a Map.
   *
   * @param json the JSON string
   * @return Map representation of the JSON
   * @throws OpenDIDVCException if parsing fails
   */
  @SuppressWarnings("unchecked")
  public static Map<String, Object> parseToMap(String json) throws OpenDIDVCException {
    if (json == null || json.trim().isEmpty()) {
      throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_JSON_STRING_REQUIRED);
    }

    try {
      return OBJECT_MAPPER.readValue(json, Map.class);
    } catch (JsonProcessingException e) {
      throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_JSON_PARSE_FAILED, e);
    }
  }

  /**
   * Converts an object to JSON string.
   *
   * @param obj the object to convert
   * @return JSON string
   * @throws OpenDIDVCException if conversion fails
   */
  public static String toJson(Object obj) throws OpenDIDVCException {
    try {
      return OBJECT_MAPPER.writeValueAsString(obj);
    } catch (JsonProcessingException e) {
      throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_JSON_SERIALIZATION_FAILED, e);
    }
  }

  /**
   * Checks if a string is valid JSON.
   *
   * @param json the string to check
   * @return true if valid JSON, false otherwise
   */
  public static boolean isValidJson(String json) {
    if (json == null || json.trim().isEmpty()) {
      return false;
    }

    try {
      OBJECT_MAPPER.readTree(json);
      return true;
    } catch (JsonProcessingException e) {
      return false;
    }
  }

  /**
   * Gets a nested value from a Map using dot notation.
   * Example: "proof.challenge" will navigate map.get("proof").get("challenge")
   *
   * @param map the source map
   * @param path the path in dot notation
   * @return the value at the path, or null if not found
   */
  @SuppressWarnings("unchecked")
  public static Object getNestedValue(Map<String, Object> map, String path) {
    if (map == null || path == null) {
      return null;
    }

    String[] keys = path.split("\\.");
    Object current = map;

    for (String key : keys) {
      if (!(current instanceof Map)) {
        return null;
      }
      current = ((Map<String, Object>) current).get(key);
      if (current == null) {
        return null;
      }
    }

    return current;
  }

  /**
   * Gets a nested String value from a Map.
   *
   * @param map the source map
   * @param path the path in dot notation
   * @return the String value, or null if not found or not a String
   */
  public static String getNestedString(Map<String, Object> map, String path) {
    Object value = getNestedValue(map, path);
    return value instanceof String ? (String) value : null;
  }
}
