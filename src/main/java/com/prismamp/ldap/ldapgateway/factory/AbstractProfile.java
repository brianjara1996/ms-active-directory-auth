package com.prismamp.ldap.ldapgateway.factory;

public abstract class AbstractProfile {

	public abstract String getSecurityPrincipal();

	public abstract String getSearchBase();

	public abstract String getSearchFilter();

	public abstract void setParameters(String domain, String username);
	
	protected String parseDomain(String domain) {
		String toRtn = "";

		int index = 0;
		for (String dc : domain.split("[.]")) {
			toRtn += ((index != 0) ? "," : "") + "DC=" + dc;
			index++;
		}
		return toRtn;
	}

	protected String getRaiz(String domain) {
		String[] splited = domain.split("[.]");
		if (splited.length > 0)
			return splited[0];
		else
			return domain;
	}
}
