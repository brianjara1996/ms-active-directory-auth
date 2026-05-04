package com.prismamp.ldap.ldapgateway.factory;

public class TypeTwoProfile extends AbstractProfile {

	private String domain_processed;
	private String username;

	@Override
	public void setParameters(String domain, String username) {
		this.username = username;
		domain_processed = parseDomain(domain);
	}

	@Override
	public String getSecurityPrincipal() {
		System.out.println(domain_processed);
		return "cn=" + username + ",ou=People," + domain_processed;
	}

	@Override
	public String getSearchBase() {
		return "cn=" + username + ",ou=People," + domain_processed;
	}

	@Override
	public String getSearchFilter() {
		return "objectClass=*";
	}

}
