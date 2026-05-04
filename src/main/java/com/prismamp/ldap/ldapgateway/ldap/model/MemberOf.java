package com.prismamp.ldap.ldapgateway.ldap.model;

import java.util.List;
import java.util.stream.Collectors;

import lombok.Getter;

@Getter
public class MemberOf {

	String name;
	String cn;
	Integer bankCode;

	public MemberOf(String memberStr) {
		this.cn = memberStr;
		String[] values = memberStr.split(",");
		this.name = values[0].strip().split("[=]")[1];

	}

	public static List<MemberOf> listStrToMemberOf(List<String> values) {
		if (values != null) {
			return values.stream().map(v -> new MemberOf(v)).collect(Collectors.toList());
		} else {
			return null;
		}
	}
}