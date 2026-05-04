package com.prismamp.ldap.ldapgateway.ldap.model;

import java.util.List;

import javax.naming.directory.Attributes;

import lombok.Getter;

@Getter
public class Ou extends AbstractAttribute {

	String name;
	String distinguishedName;
	List<LdapUser> users = null;

	public Ou(Attributes attrs, List<LdapUser> users) {
		this.name = tryValue(attrs, "name");
		this.distinguishedName = tryValue(attrs, "distinguishedName");
		this.users = users;
	}
}
