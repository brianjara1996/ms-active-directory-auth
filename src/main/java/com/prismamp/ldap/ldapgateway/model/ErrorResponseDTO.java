package com.prismamp.ldap.ldapgateway.model;

import com.prismamp.ldap.ldapgateway.model.ErrorResponse.ErrorModel;

import lombok.Getter;
import lombok.Setter;

@Getter
@Setter
public class ErrorResponseDTO {

	private ErrorModel error;

}
