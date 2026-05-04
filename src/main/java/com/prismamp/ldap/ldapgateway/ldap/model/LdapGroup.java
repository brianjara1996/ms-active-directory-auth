package com.prismamp.ldap.ldapgateway.ldap.model;

import java.util.List;

import javax.naming.directory.Attributes;

import lombok.Getter;

@Getter
public class LdapGroup extends AbstractAttribute {

	String samAccountName;
	String distinguishedName;
	List<MemberOf> memberOf;

	public LdapGroup(Attributes attrs) {
		this.samAccountName = tryValue(attrs, "sAMAccountName");
		this.distinguishedName = tryValue(attrs, "distinguishedName");
		this.memberOf = MemberOf.listStrToMemberOf(tryValues(attrs, "member"));
	}

}
