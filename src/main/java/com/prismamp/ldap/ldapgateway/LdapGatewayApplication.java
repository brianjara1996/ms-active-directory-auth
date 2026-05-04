package com.prismamp.ldap.ldapgateway;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

import com.prismamp.ldap.ldapgateway.model.ErrorResponse.ETypeError;

@SpringBootApplication
public class LdapGatewayApplication {

	public static void main(String[] args) {	
		ETypeError.API_PREFIX = "LDAP-GW-";				
		SpringApplication.run(LdapGatewayApplication.class, args);
		
	}

}