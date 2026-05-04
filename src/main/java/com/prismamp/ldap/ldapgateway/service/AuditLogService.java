package com.prismamp.ldap.ldapgateway.service;

import com.prismamp.ldap.ldapgateway.config.AppProperties;
import com.prismamp.ldap.ldapgateway.ldap.model.AdmConnConf;
import com.prismamp.ldap.ldapgateway.model.AuditLogRequestBody;
import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Service;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;

@Service
public class AuditLogService {

    private static final Logger LOGGER = LogManager.getLogger(AuditLogService.class);

    private final WebClient webClient;

    public AuditLogService(@Autowired AppProperties properties) {
        String auditLogsURL = properties.getAuditLogsUrl();
        this.webClient = WebClient.builder().baseUrl(auditLogsURL)
                .defaultHeader(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE)
                .build();
    }

    public void logAudit(String actionName, String description, AdmConnConf.RequestUser requestUser) {
        AuditLogRequestBody auditLogRequestBody = new AuditLogRequestBody(actionName, requestUser.getUsername(), requestUser.getApplicationCode(), description);
        webClient.post()
                .uri("/v1/audit/log")
                .body(Mono.just(auditLogRequestBody), AuditLogRequestBody.class)
                .retrieve()
                .toBodilessEntity()
                .subscribe(response -> {
                    LOGGER.log(Level.INFO, "Active Directory operation audit Log successfully");
                }, error -> {
                    LOGGER.log(Level.ERROR, "AuditLogs Failed Invocation: " + error.getMessage());
                });
    }

}
