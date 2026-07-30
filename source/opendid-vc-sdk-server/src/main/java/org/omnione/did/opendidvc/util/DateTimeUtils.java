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

import java.time.Instant;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import org.omnione.did.opendidvc.exception.OpenDIDVCErrorCode;
import org.omnione.did.opendidvc.exception.OpenDIDVCException;

/**
 * Utility class for date and time operations.
 */
public class DateTimeUtils {

  // ISO 8601 format: 2025-11-20T04:54:27Z
  private static final DateTimeFormatter ISO_FORMATTER = DateTimeFormatter.ISO_DATE_TIME;

  /**
   * Parses an ISO 8601 date-time string to Instant.
   *
   * @param dateTimeString the date-time string (e.g., "2025-11-20T04:54:27Z")
   * @return Instant representing the date-time
   * @throws OpenDIDVCException if parsing fails
   */
  public static Instant parseToInstant(String dateTimeString) throws OpenDIDVCException {
    if (dateTimeString == null || dateTimeString.trim().isEmpty()) {
      throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_DATETIME_STRING_REQUIRED);
    }

    try {
      return ZonedDateTime.parse(dateTimeString, ISO_FORMATTER).toInstant();
    } catch (DateTimeParseException e) {
      throw new OpenDIDVCException(OpenDIDVCErrorCode.ERR_CODE_DATETIME_PARSE_FAILED,
          dateTimeString, e);
    }
  }

  /**
   * Checks if the current time is within the valid period.
   *
   * @param validFrom the start of the valid period
   * @param validUntil the end of the valid period
   * @return true if current time is within the period, false otherwise
   */
  public static boolean isCurrentlyValid(Instant validFrom, Instant validUntil) {
    Instant now = Instant.now();
    return !now.isBefore(validFrom) && !now.isAfter(validUntil);
  }

  /**
   * Checks if the current time is within the valid period specified by ISO strings.
   *
   * @param validFromString the start of the valid period (ISO 8601 format)
   * @param validUntilString the end of the valid period (ISO 8601 format)
   * @return true if current time is within the period, false otherwise
   * @throws OpenDIDVCException if parsing fails
   */
  public static boolean isCurrentlyValid(String validFromString, String validUntilString)
      throws OpenDIDVCException {
    Instant validFrom = parseToInstant(validFromString);
    Instant validUntil = parseToInstant(validUntilString);
    return isCurrentlyValid(validFrom, validUntil);
  }

  /**
   * Checks if a date-time is in the past.
   *
   * @param dateTime the date-time to check
   * @return true if the date-time is before now, false otherwise
   */
  public static boolean isPast(Instant dateTime) {
    return dateTime.isBefore(Instant.now());
  }

  /**
   * Checks if a date-time is in the future.
   *
   * @param dateTime the date-time to check
   * @return true if the date-time is after now, false otherwise
   */
  public static boolean isFuture(Instant dateTime) {
    return dateTime.isAfter(Instant.now());
  }

  /**
   * Formats an Instant to ISO 8601 string.
   *
   * @param instant the instant to format
   * @return ISO 8601 formatted string
   */
  public static String formatToIso(Instant instant) {
    if (instant == null) {
      return null;
    }
    return ISO_FORMATTER.format(instant.atZone(java.time.ZoneOffset.UTC));
  }
}
