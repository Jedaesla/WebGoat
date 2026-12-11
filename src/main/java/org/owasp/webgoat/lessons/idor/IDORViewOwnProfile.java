/*
 * SPDX-FileCopyrightText: Copyright © 2017 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.idor;

import java.util.HashMap;
import java.util.Map;
import lombok.extern.slf4j.Slf4j;
import org.owasp.webgoat.container.session.LessonSession;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
@Slf4j
public class IDORViewOwnProfile {

  private final LessonSession userSessionData;

  public IDORViewOwnProfile(LessonSession userSessionData) {
    this.userSessionData = userSessionData;
  }

  @GetMapping(
      path = {"/IDOR/own", "/IDOR/profile"},
      produces = {"application/json"})
  @ResponseBody
  public ResponseEntity<?> invoke() {
    Map<String, Object> details = new HashMap<>();
    try {
      Object authUser = userSessionData.getValue("idor-authenticated-as");

      // 1. CONTROL DE AUTENTICACIÓN: verificar que exista sesión activa
      if (authUser == null) {
        details.put("error", "Authentication required");
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(details); // 401
      }

      // 2. CONTROL DE AUTORIZACIÓN: solo 'tom' tiene permiso para ver este perfil
      if (!"tom".equals(authUser)) {
        details.put("error", "You do not have privileges to view the profile.");
        return ResponseEntity.status(HttpStatus.FORBIDDEN).body(details); // 403
      }

      // 3. CONTROL DE VALIDACIÓN DE ENTRADAS: el userId en sesión debe ser numérico
      String authUserId = (String) userSessionData.getValue("idor-authenticated-user-id");
      if (authUserId == null || !authUserId.matches("\\d+")) {
        details.put("error", "Invalid user ID format");
        return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(details); // 400
      }

      UserProfile userProfile = new UserProfile(authUserId);
      details.put("userId", userProfile.getUserId());
      details.put("name", userProfile.getName());
      details.put("color", userProfile.getColor());
      details.put("size", userProfile.getSize());
      details.put("role", userProfile.getRole());
      return ResponseEntity.ok(details); // 200

    } catch (Exception ex) {
      // 4. CONTROL DE MANEJO DE ERRORES: registrar internamente sin exponer detalles al cliente
      log.error("something went wrong: {}", ex.getMessage());
      details.clear();
      details.put("error", "Internal server error");
      return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(details); // 500
    }
  }
}
