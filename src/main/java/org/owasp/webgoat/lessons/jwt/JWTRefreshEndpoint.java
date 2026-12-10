/*
- SPDX-FileCopyrightText: Copyright © 2018 WebGoat authors
- SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.jwt;

import static org.owasp.webgoat.container.assignments.AttackResultBuilder.failed;
import static org.owasp.webgoat.container.assignments.AttackResultBuilder.success;
import static org.springframework.http.ResponseEntity.ok;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import javax.crypto.SecretKey;
import org.owasp.webgoat.container.assignments.AssignmentEndpoint;
import org.owasp.webgoat.container.assignments.AssignmentHints;
import org.owasp.webgoat.container.assignments.AttackResult;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
@AssignmentHints({
  "jwt-refresh-hint1",
  "jwt-refresh-hint2",
  "jwt-refresh-hint3",
  "jwt-refresh-hint4"
})
public class JWTRefreshEndpoint implements AssignmentEndpoint {

  // 1. Secretos inyectados desde variables de entorno (nunca hardcodeados)
  private final String appPassword;
  private final SecretKey jwtSigningKey;

  // 2. Generador criptográficamente seguro y almacenamiento thread-safe vinculado al usuario
  private static final SecureRandom SECURE_RANDOM = new SecureRandom();
  private static final Map<String, String> validRefreshTokens = new ConcurrentHashMap<>();

  public JWTRefreshEndpoint(
      @Value("${app.auth.password}") String appPassword,
      @Value("${jwt.secret.key}") String jwtSecretKey) {
    if (appPassword == null || appPassword.isBlank()) {
      throw new IllegalStateException("La variable de entorno APP_AUTH_PASSWORD es obligatoria.");
    }
    // HS512 requiere una clave de al menos 64 bytes (512 bits)
    if (jwtSecretKey == null || jwtSecretKey.getBytes(StandardCharsets.UTF_8).length < 64) {
      throw new IllegalStateException(
          "La variable JWT_SECRET_KEY es obligatoria y debe tener al menos 64 bytes.");
    }
    this.appPassword = appPassword;
    this.jwtSigningKey = Keys.hmacShaKeyFor(jwtSecretKey.getBytes(StandardCharsets.UTF_8));
  }

  @PostMapping(
      value = "/JWT/refresh/login",
      consumes = MediaType.APPLICATION_JSON_VALUE,
      produces = MediaType.APPLICATION_JSON_VALUE)
  @ResponseBody
  public ResponseEntity> follow(
      @RequestBody(required = false) Map<String, Object> json) {
    if (json == null) {
      return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
    }
    String user = (String) json.get("user");
    String password = (String) json.get("password");

    // 3. Comparación en tiempo constante para evitar ataques de temporización (timing attacks)
    if ("Jerry".equalsIgnoreCase(user)
        && password != null
        && MessageDigest.isEqual(
            appPassword.getBytes(StandardCharsets.UTF_8),
            password.getBytes(StandardCharsets.UTF_8))) {
      return ok(createNewTokens(user));
    }
    return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
  }

  private Map<String, Object> createNewTokens(String user) {
    long nowMillis = System.currentTimeMillis();
    Date issuedAt = new Date(nowMillis);
    // 4. Expiración corta real (ej. 15 minutos) para el access token
    Date expiration = new Date(nowMillis + TimeUnit.MINUTES.toMillis(15));

    String token =
        Jwts.builder()
            .claim("admin", false)
            .claim("user", user)
            .setIssuedAt(issuedAt)
            .setExpiration(expiration)
            .signWith(jwtSigningKey, SignatureAlgorithm.HS512)
            .compact();

    // 5. Generación criptográfica del refresh token (256 bits) vinculado al usuario
    byte[] randomBytes = new byte[32];
    SECURE_RANDOM.nextBytes(randomBytes);
    String refreshToken = Base64.getUrlEncoder().withoutPadding().encodeToString(randomBytes);

    validRefreshTokens.put(refreshToken, user);

    Map<String, Object> tokenJson = new HashMap<>();
    tokenJson.put("access_token", token);
    tokenJson.put("refresh_token", refreshToken);
    return tokenJson;
  }

  @PostMapping("/JWT/refresh/checkout")
  @ResponseBody
  public ResponseEntity<AttackResult> checkout(
      @RequestHeader(value = "Authorization", required = false) String token) {
    if (token == null || !token.startsWith("Bearer ")) {
      return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
    }
    try {
      String rawToken = token.substring(7);
      // 6. parseClaimsJws() rechaza automáticamente tokens sin firma ("alg": "none")
      Jws<Claims> jws =
          Jwts.parserBuilder().setSigningKey(jwtSigningKey).build().parseClaimsJws(rawToken);

      String user = jws.getBody().get("user", String.class);
      if ("Tom".equals(user)) {
        return ok(success(this).build());
      }
      return ok(failed(this).feedback("jwt-refresh-not-tom").feedbackArgs(user).build());
    } catch (ExpiredJwtException e) {
      return ok(failed(this).output("Token expirado").build());
    } catch (JwtException e) {
      return ok(failed(this).feedback("jwt-invalid-token").build());
    }
  }

  @PostMapping("/JWT/refresh/newToken")
  @ResponseBody
  public ResponseEntity> newToken(
      @RequestHeader(value = "Authorization", required = false) String token,
      @RequestBody(required = false) Map<String, Object> json) {
    if (token == null || !token.startsWith("Bearer ") || json == null) {
      return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
    }

    String rawToken = token.substring(7);
    String user;
    try {
      // Verifica la firma incluso si el token ya expiró
      Jws<Claims> jws =
          Jwts.parserBuilder().setSigningKey(jwtSigningKey).build().parseClaimsJws(rawToken);
      user = jws.getBody().get("user", String.class);
    } catch (ExpiredJwtException e) {
      // Solo se confía en los claims si la firma criptográfica del token expirado es válida
      user = e.getClaims().get("user", String.class);
    } catch (JwtException e) {
      // 7. Rechaza tokens manipulados o con firma inválida
      return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
    }

    String refreshToken = (String) json.get("refresh_token");
    if (user == null || refreshToken == null) {
      return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
    }

    // 8. Rotación atómica verificando que el refresh_token pertenezca exactamente a ese usuario
    String tokenOwner = validRefreshTokens.remove(refreshToken);
    if (user.equals(tokenOwner)) {
      return ok(createNewTokens(user));
    }

    return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
  }
}
