package com.prismamp.ldap.ldapgateway.ldap.model;

import lombok.Getter;
import lombok.Setter;

@Getter
@Setter
public class AdmConnConf {
	String host;
	int port;
	boolean ssl;
	String userName;
	String password;
	boolean disableEndpointIdentification;
	RequestUser requestUser;

	@Getter
	@Setter
	public static class RequestUser {
		String applicationCode;
		String username;
	}

}
