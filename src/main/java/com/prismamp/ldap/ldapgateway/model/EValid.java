package com.prismamp.ldap.ldapgateway.model;

import lombok.Getter;

@Getter
public enum EValid {
	VALID("OK"), INVALID("FAIL");

	private String value;

	public String getValue() {
		return value;
	}

	EValid(String value) {
		this.value = value;
	}

}
