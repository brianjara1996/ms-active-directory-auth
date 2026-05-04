package com.prismamp.ldap.ldapgateway.model;

import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.Setter;

@Getter
@Setter
@AllArgsConstructor
public class AuditLogRequestBody {

    String action;
    String username;
    String applicationCode;
    String description;

}
