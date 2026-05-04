package com.prismamp.ldap.ldapgateway.ldap.model;

import java.util.ArrayList;
import java.util.List;

import javax.naming.NamingEnumeration;
import javax.naming.directory.Attributes;

public abstract class AbstractAttribute {
	protected String tryValue(Attributes attrs, String key) {
		try {
			return (String) attrs.get(key).get();
		} catch (Exception e) {
			return null;
		}
	}

	protected List<String> tryValues(Attributes attrs, String key) {
		try {
			NamingEnumeration<?> values = attrs.get(key).getAll();
			List<String> strValues = new ArrayList<>();
			while (values.hasMore()) {
				strValues.add((String) values.next());
			}
			return strValues;
		} catch (Exception e) {
			return new ArrayList<String>();
		}
	}
	
	protected String parseDomain(String domain) {
		String toRtn = "";

		int index = 0;
		for (String dc : domain.split("[.]")) {
			toRtn += ((index != 0) ? "," : "") + "DC=" + dc;
			index++;
		}
		return toRtn;
	}
}
