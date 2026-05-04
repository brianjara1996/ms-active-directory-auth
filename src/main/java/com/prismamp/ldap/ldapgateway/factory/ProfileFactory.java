package com.prismamp.ldap.ldapgateway.factory;

public class ProfileFactory {

	public static AbstractProfile getProfile(String type_profile) {
		return getProfile(ETypeProfile.valueOf(type_profile));
	}

	public static AbstractProfile getProfile(ETypeProfile type_profile) {
		switch (type_profile) {
		case TYPE1: {
			return new TypeOneProfile();
		}
		case TYPE2: {
			return new TypeTwoProfile();
		}
		default:
			return new TypeOneProfile();
		}
	}
}
