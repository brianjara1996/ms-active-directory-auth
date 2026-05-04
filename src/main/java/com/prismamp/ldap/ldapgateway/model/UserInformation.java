package com.prismamp.ldap.ldapgateway.model;

import java.util.List;

import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.Setter;

@Getter
@Setter
@AllArgsConstructor
public class UserInformation {
	private List<String> groups;
	private String username;
}
