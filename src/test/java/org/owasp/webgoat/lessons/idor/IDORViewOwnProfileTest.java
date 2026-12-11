package org.owasp.webgoat.lessons.idor;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.owasp.webgoat.container.session.LessonSession;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

class IDORViewOwnProfileTest {

  private MockMvc mockMvc;
  private LessonSession userSessionData;

  @BeforeEach
  void setUp() {
    userSessionData = mock(LessonSession.class);
    IDORViewOwnProfile controller = new IDORViewOwnProfile(userSessionData);
    mockMvc = MockMvcBuilders.standaloneSetup(controller).build();
  }

  // 1. PRUEBA NEGATIVA DE AUTENTICACIÓN
  @Test
  void shouldReturn401WhenUserIsNotAuthenticated() throws Exception {
    when(userSessionData.getValue("idor-authenticated-as")).thenReturn(null);

    mockMvc.perform(get("/IDOR/profile"))
        .andExpect(status().isUnauthorized())
        .andExpect(jsonPath("$.error").value("Authentication required"));
  }

  // 2. PRUEBA NEGATIVA DE AUTORIZACIÓN
  @Test
  void shouldReturn403WhenUserIsNotAuthorized() throws Exception {
    when(userSessionData.getValue("idor-authenticated-as")).thenReturn("buffalo");

    mockMvc.perform(get("/IDOR/profile"))
        .andExpect(status().isForbidden())
        .andExpect(jsonPath("$.error").value("You do not have privileges to view the profile."));
  }

  // 3. PRUEBA NEGATIVA DE VALIDACIÓN DE ENTRADAS
  @Test
  void shouldReturn400WhenUserIdIsInvalid() throws Exception {
    when(userSessionData.getValue("idor-authenticated-as")).thenReturn("tom");
    when(userSessionData.getValue("idor-authenticated-user-id")).thenReturn("abc'; DROP TABLE--");

    mockMvc.perform(get("/IDOR/profile"))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("Invalid user ID format"));
  }

  // 4. PRUEBA NEGATIVA DE MANEJO DE ERRORES
  @Test
  void shouldReturn500WithoutStackTraceWhenInternalErrorOccurs() throws Exception {
    when(userSessionData.getValue("idor-authenticated-as"))
        .thenThrow(new RuntimeException("NullPointerException in SQLConnection line 88"));

    mockMvc.perform(get("/IDOR/profile"))
        .andExpect(status().isInternalServerError())
        .andExpect(jsonPath("$.error").value("Internal server error"))
        .andExpect(content().string(not(containsString("NullPointerException"))))
        .andExpect(content().string(not(containsString("SQLConnection"))));
  }
}
