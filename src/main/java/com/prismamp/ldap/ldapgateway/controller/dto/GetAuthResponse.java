package com.prismamp.ldap.ldapgateway.controller.dto;

import java.util.Map;

import lombok.AllArgsConstructor;
import lombok.Getter;

@Getter
@AllArgsConstructor
public class GetAuthResponse {

	private Boolean isValid;
	private Map<String,Object> content;

}
