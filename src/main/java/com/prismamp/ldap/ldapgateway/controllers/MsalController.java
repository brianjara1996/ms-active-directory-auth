package com.prismamp.ldap.ldapgateway.controllers;

import java.net.MalformedURLException;
import java.util.List;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.lang.NonNull;
import org.springframework.lang.Nullable;
import org.springframework.util.MultiValueMap;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import com.prismamp.ldap.ldapgateway.controller.dto.PostAuthResponse;
import com.prismamp.ldap.ldapgateway.model.ErrorResponse.ETypeError;
import com.prismamp.ldap.ldapgateway.model.ErrorResponse.ExceptionResponse;
import com.prismamp.ldap.ldapgateway.model.UserInformation;
import com.prismamp.ldap.ldapgateway.service.MsalValidationService;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jws;

@RestController
@RequestMapping("/msal")
public class MsalController extends AuthController {

	@Autowired
	MsalValidationService msalValidationService;

	@PostMapping(path = "/auth", produces = MediaType.APPLICATION_JSON_VALUE, consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE)
	@ResponseStatus(code = HttpStatus.CREATED)
	PostAuthResponse postAuth(@NonNull @RequestHeader("Client-Id") String clientId,
			@NonNull @RequestHeader("Tenant-Id") String tenantId,
			@Nullable @RequestHeader("disable-sso-check") Boolean disableSsoCheck,
			@RequestBody MultiValueMap<String, String> paramsBody) throws ExceptionResponse, MalformedURLException {

		
		if (disableSsoCheck != null && disableSsoCheck)
			return new PostAuthResponse(token_service.generateToken(null, null), null, null, null, null);

		String headerAuthorization = HttpHeaders.AUTHORIZATION;

		if (paramsBody == null || paramsBody.get(headerAuthorization) == null
				|| (paramsBody.get(headerAuthorization) != null && paramsBody.get(headerAuthorization).size() != 1))
			throw new ExceptionResponse(ETypeError.FORBIDDEN, "Invalid Token.");

		Jws<Claims> claims = msalValidationService.decodeAndVerifyToken(
				paramsBody.get(headerAuthorization).get(0).replace("Bearer ", "").replace("bearer ", ""), tenantId,
				clientId);

		String email = claims.getBody().get("preferred_username", String.class);
		@SuppressWarnings("unchecked")
		List<String> groups = claims.getBody().get("groups", List.class);

		UserInformation user = new UserInformation(groups,
				(email != null && email.contains("@")) ? email.split("[@]")[0] : "Undefined");

		return new PostAuthResponse(token_service.generateToken(user, null), null, groups, null, null);

	}

}
