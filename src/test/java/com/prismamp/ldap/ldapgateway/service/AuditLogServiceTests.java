package com.prismamp.ldap.ldapgateway.service;

import com.prismamp.ldap.ldapgateway.config.AppProperties;
import com.prismamp.ldap.ldapgateway.ldap.model.AdmConnConf;
import com.prismamp.ldap.ldapgateway.model.AuditLogRequestBody;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentMatchers;
import org.mockito.MockedStatic;
import org.mockito.Mockito;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.times;

public class AuditLogServiceTests {

    private AppProperties properties;

    private WebClient webClientInstanceMock;

    private AuditLogService auditLogService;

    @BeforeEach
    public void setup() {
        this.properties = mock(AppProperties.class);
        String auditLogsUrl = "http://localhost:8406";
        when(properties.getAuditLogsUrl()).thenReturn(auditLogsUrl);
        try (MockedStatic<WebClient> mockedWebClient = Mockito.mockStatic(WebClient.class)) {
            WebClient.Builder builderMock = mock(WebClient.Builder.class);
            when(builderMock.baseUrl(auditLogsUrl)).thenReturn(builderMock);
            when(builderMock.defaultHeader(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE)).thenReturn(builderMock);
            this.webClientInstanceMock = mock(WebClient.class);
            when(builderMock.build()).thenReturn(webClientInstanceMock);
            mockedWebClient.when(WebClient::builder).thenReturn(builderMock);

            this.auditLogService = new AuditLogService(properties);
        }
    }

    @Test
    public void testLogAudit() {
        WebClient.RequestBodyUriSpec uriSpecMock = mock(WebClient.RequestBodyUriSpec.class);
        WebClient.RequestBodySpec requestBodySpecMock = mock(WebClient.RequestBodySpec.class);
        var requestHeadersSpecMock = mock(WebClient.RequestHeadersSpec.class);
        WebClient.ResponseSpec responseSpecMock = mock(WebClient.ResponseSpec.class);
        when(responseSpecMock.toBodilessEntity()).thenReturn(Mono.just(ResponseEntity.ok().<Void>build()));
        when(requestHeadersSpecMock.retrieve()).thenReturn(responseSpecMock);
        when(requestBodySpecMock.body(ArgumentMatchers.<Mono<AuditLogRequestBody>>any(), ArgumentMatchers.<Class<AuditLogRequestBody>>any())).thenReturn(requestHeadersSpecMock);
        when(uriSpecMock.uri("/v1/audit/log")).thenReturn(requestBodySpecMock);
        when(webClientInstanceMock.post()).thenReturn(uriSpecMock);

        AdmConnConf.RequestUser requestUserTest = new AdmConnConf.RequestUser();
        requestUserTest.setUsername("usernameTest");
        requestUserTest.setApplicationCode("APPLICATION_CODE_TEST");
        auditLogService.logAudit("CREATE", "Crear usuario", requestUserTest);

        verify(webClientInstanceMock, times(1)).post();
        verify(uriSpecMock, times(1)).uri("/v1/audit/log");
        verify(requestBodySpecMock, times(1)).body(ArgumentMatchers.<Mono<AuditLogRequestBody>>any(), ArgumentMatchers.<Class<AuditLogRequestBody>>any());
        verify(requestHeadersSpecMock, times(1)).retrieve();
        verify(responseSpecMock, times(1)).toBodilessEntity();
    }

    @Test
    public void testLogAudit_Error() {
        WebClient.RequestBodyUriSpec uriSpecMock = mock(WebClient.RequestBodyUriSpec.class);
        WebClient.RequestBodySpec requestBodySpecMock = mock(WebClient.RequestBodySpec.class);
        var requestHeadersSpecMock = mock(WebClient.RequestHeadersSpec.class);
        WebClient.ResponseSpec responseSpecMock = mock(WebClient.ResponseSpec.class);
        when(responseSpecMock.toBodilessEntity()).thenReturn(Mono.error(new RuntimeException("Any Error Message")));
        when(requestHeadersSpecMock.retrieve()).thenReturn(responseSpecMock);
        when(requestBodySpecMock.body(ArgumentMatchers.<Mono<AuditLogRequestBody>>any(), ArgumentMatchers.<Class<AuditLogRequestBody>>any())).thenReturn(requestHeadersSpecMock);
        when(uriSpecMock.uri("/v1/audit/log")).thenReturn(requestBodySpecMock);
        when(webClientInstanceMock.post()).thenReturn(uriSpecMock);

        AdmConnConf.RequestUser requestUserTest = new AdmConnConf.RequestUser();
        requestUserTest.setUsername("usernameTest");
        requestUserTest.setApplicationCode("APPLICATION_CODE_TEST");
        auditLogService.logAudit("CREATE", "Crear usuario", requestUserTest);

        verify(webClientInstanceMock, times(1)).post();
        verify(uriSpecMock, times(1)).uri("/v1/audit/log");
        verify(requestBodySpecMock, times(1)).body(ArgumentMatchers.<Mono<AuditLogRequestBody>>any(), ArgumentMatchers.<Class<AuditLogRequestBody>>any());
        verify(requestHeadersSpecMock, times(1)).retrieve();
        verify(responseSpecMock, times(1)).toBodilessEntity();
    }

}
