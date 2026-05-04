package com.prismamp.ldap.ldapgateway.controller.dto;

import java.util.HashMap;
import java.util.List;

import com.prismamp.ldap.ldapgateway.model.EValid;
import com.prismamp.ldap.ldapgateway.model.ErrorResponse.ErrorMessage;
import com.prismamp.ldap.ldapgateway.service.TokenService.Token;

import lombok.AllArgsConstructor;
import lombok.Getter;

@Getter
@AllArgsConstructor
public class PostAuthResponse {

	private Token access_token;
	private HashMap<String, EValid> validGroups;
	private List<String> groups;
	private HashMap<String,  List<ErrorMessage>> errors;
	private String username;

}
