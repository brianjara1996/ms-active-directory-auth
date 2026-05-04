package com.prismamp.ldap.ldapgateway.ldap.model;

import java.util.List;

import com.prismamp.ldap.ldapgateway.model.Member;

import lombok.AllArgsConstructor;
import lombok.Getter;

@Getter
@AllArgsConstructor
public class Group {
	String sAMAccountName;
	String distinguishedName;
	List<Member> members;
	List<LdapUser> memberUsers;
}
