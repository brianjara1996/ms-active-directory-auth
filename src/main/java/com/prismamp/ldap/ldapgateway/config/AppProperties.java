package com.prismamp.ldap.ldapgateway.config;

import java.util.ArrayList;
import java.util.List;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

import lombok.Getter;
import lombok.Setter;

@Getter
@Setter
@Component
@ConfigurationProperties(prefix = "app")
public class AppProperties {

	private Long tokenExpiration;
	private String secretJwt;
	private List<LDAPServerConfig> ldapServers = new ArrayList<>();
	private String dockerImageForTest;
	private Integer ldapTimeOutMs;
	private String auditLogsUrl;

	@Getter
	@Setter
	public static class LDAPServerConfig {

		private String url;
		private String domainName;

	}

}
