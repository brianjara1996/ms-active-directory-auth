package com.prismamp.ldap.ldapgateway.controller.dto;

import com.prismamp.ldap.ldapgateway.ldap.model.AdmConnConf;

import lombok.Getter;
import lombok.Setter;

@Getter
@Setter
public class GetGroupsRequest {

	AdmConnConf configuration;
	Search params;
	
	@Getter
	@Setter
	public class Search {
		String ou;
	}
}
