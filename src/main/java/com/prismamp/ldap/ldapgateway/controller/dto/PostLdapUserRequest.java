package com.prismamp.ldap.ldapgateway.controller.dto;

import com.prismamp.ldap.ldapgateway.ldap.model.LdapUser;

import lombok.Getter;
import lombok.Setter;

@Getter
@Setter
public class PostLdapUserRequest {

	UserData userData;

	@Getter
	@Setter
		public class UserData {
			String userName;
			String domain;
			String ou;
			String password;
			Boolean enable;
			String givenName;
			String sn;
			String email;
			String dni;
			Boolean unlock;
			String bankCode;
		}

	public LdapUser getUser() {
		return new LdapUser(userData.getUserName(), userData.getDomain(), userData.getOu(), userData.getPassword(),
				userData.getEmail(), userData.getDni());
	}
}
