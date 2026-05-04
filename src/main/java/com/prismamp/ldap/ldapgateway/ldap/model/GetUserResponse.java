package com.prismamp.ldap.ldapgateway.ldap.model;

import java.util.List;

import lombok.AllArgsConstructor;
import lombok.Getter;

@Getter
@AllArgsConstructor
public class GetUserResponse {
	List<LdapUser> users;
}