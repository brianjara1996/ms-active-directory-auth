package com.prismamp.ldap.ldapgateway.factory;

public class TypeOneProfile extends AbstractProfile {

	private String domain_processed;
	private String domain;
	private String username;

	@Override
	public void setParameters(String domain, String username) {
		this.domain = domain;
		this.username = username;
	}

	@Override
	public String getSecurityPrincipal() {

		this.domain_processed = getRaiz(domain);
		return (domain_processed == null || domain_processed.equals("")) ? username
				: domain_processed + "\\" + username;
	}

	@Override
	public String getSearchBase() {
		return parseDomain(domain);
	}

	@Override
	public String getSearchFilter() {
		return "(&(objectClass=user)(sAMAccountName=" + username + "))";
	}

}
