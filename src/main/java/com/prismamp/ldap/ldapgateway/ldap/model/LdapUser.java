package com.prismamp.ldap.ldapgateway.ldap.model;

import java.util.HashMap;
import java.util.List;

import javax.naming.directory.Attributes;

import lombok.Getter;

@Getter
public class LdapUser extends AbstractAttribute {

	String cn;
	String name;
	String samAccountName;
	String userPrincipalName;
	String displayName;
	String givenName;
	String sn;
	String distinguishedName;
	String password;
	String ou;
	List<MemberOf> memberOf;
	String accountExpires;
	String mail;
	String dni;
	String userAccountControl;
	String badPwdCount;
	String lockoutTime;

	public LdapUser(String userName, String domain, String ou, String password, String email, String dni) {
		this.cn = this.name = this.samAccountName = this.displayName = this.givenName = this.sn = userName;
		this.userPrincipalName = userName + "@" + domain; // Domain format xxxx.com.ar
		String domainDc = parseDomain(domain);
		this.distinguishedName = "CN=" + userName + (!ou.equals("") && ou != null ? "," + ou : "") + "," + domainDc;
		this.ou = ou + "," + domainDc;
		this.password = password;
		this.mail = email;
		this.dni = dni;	
	}

	public LdapUser(Attributes attrs) {
		this.cn = tryValue(attrs, "cn");
		this.name = tryValue(attrs, "name");
		this.samAccountName = tryValue(attrs, "sAMAccountName");
		this.userPrincipalName = tryValue(attrs, "userPrincipalName");
		this.displayName = tryValue(attrs, "displayName");
		this.givenName = tryValue(attrs, "givenName");
		this.sn = tryValue(attrs, "sn");
		this.distinguishedName = tryValue(attrs, "distinguishedName");
		this.memberOf = MemberOf.listStrToMemberOf(tryValues(attrs, "memberOf"));
		this.accountExpires = tryValue(attrs, "accountExpires");
		this.mail = tryValue(attrs, "mail");
		this.dni = tryValue(attrs, "description");
		this.userAccountControl  = tryValue(attrs, "userAccountControl");
		this.badPwdCount = tryValue(attrs,"badPwdCount");
		this.lockoutTime = tryValue(attrs,"lockoutTime");
	}

	public HashMap<String, Object> internalAttributes() {
		HashMap<String, Object> attributes = new HashMap<>();
		
		if(mail != null) {
			attributes.put("mail", mail);
		}
		if(dni != null) {
			attributes.put("description", dni);			
		}
		
		attributes.put("cn", cn);
		attributes.put("name", name);
		attributes.put("sAMAccountName", samAccountName);
		attributes.put("userPrincipalName", userPrincipalName);
		attributes.put("displayName", displayName);
		attributes.put("givenName", givenName);
		attributes.put("sn", sn);
		attributes.put("accountExpires", this.accountExpires == null ? "0" : this.accountExpires);
		/*
		if(userAccountControl != null) {
			attributes.put("userAccountControl", userAccountControl);
		}
		// Para crear usuario no se necesita
		if(badPwdCount != null) {
			attributes.put("badPwdCount", badPwdCount);			
		}*/

		return attributes;
	}

}
