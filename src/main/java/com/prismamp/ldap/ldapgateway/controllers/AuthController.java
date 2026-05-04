package com.prismamp.ldap.ldapgateway.controllers;

import java.util.List;

import javax.naming.NamingException;

import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.util.MultiValueMap;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;

import com.prismamp.ldap.ldapgateway.controller.dto.GetAuthResponse;
import com.prismamp.ldap.ldapgateway.model.ErrorResponse;
import com.prismamp.ldap.ldapgateway.model.ErrorResponse.ETypeError;
import com.prismamp.ldap.ldapgateway.model.ErrorResponse.ExceptionResponse;
import com.prismamp.ldap.ldapgateway.service.LDAPService;
import com.prismamp.ldap.ldapgateway.service.TokenService;
import com.prismamp.ldap.ldapgateway.service.TokenService.ValidToken;

import io.micrometer.common.lang.Nullable;
import jakarta.servlet.http.HttpServletRequest;

public class AuthController {

	private static Logger LOGGER = LogManager.getLogger(LDAPService.class);
	
	@Autowired
	private HttpServletRequest request;

	@Autowired
	protected TokenService token_service;

	@GetMapping(path = "/auth", produces = MediaType.APPLICATION_JSON_VALUE)
	@ResponseStatus(code = HttpStatus.OK)
	GetAuthResponse getAuth(@Nullable @RequestHeader(HttpHeaders.AUTHORIZATION) String authorization,
			@Nullable @RequestParam String token) throws ExceptionResponse {

		ValidToken isValid = null;
		if (token != null && !token.isEmpty()) {
			isValid = token_service.verifyToken(token);
		} else if (authorization != null && !authorization.isEmpty()) {
			isValid = token_service.verifyToken(authorization);
		} else {
			throw new ExceptionResponse(ETypeError.FORBIDDEN, "Invalid token param.");
		}

		if (!isValid.isValid())
			throw new ExceptionResponse(ETypeError.FORBIDDEN, "Invalid token.");
		return new GetAuthResponse(isValid.isValid(), isValid.getContent());
	}

	@PostMapping(path = "/auth/verify", produces = MediaType.APPLICATION_JSON_VALUE, consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE)
	@ResponseStatus(code = HttpStatus.OK)
	GetAuthResponse getAuthVerify(@Nullable @RequestBody MultiValueMap<String, String> paramsBody)
			throws ExceptionResponse {

		ValidToken isValid = null;

		if (paramsBody != null && paramsBody.get(HttpHeaders.AUTHORIZATION) != null) {
			List<String> values = paramsBody.get(HttpHeaders.AUTHORIZATION);
			if (values.size() > 0) {
				isValid = token_service.verifyToken(values.get(0));
			}
		} else {
			throw new ExceptionResponse(ETypeError.FORBIDDEN, "Invalid token param.");
		}

		if (isValid == null || !isValid.isValid()) {
			throw new ExceptionResponse(ETypeError.FORBIDDEN, "Invalid token.");
		}
		return new GetAuthResponse(isValid.isValid(), isValid.getContent());
	}

	@ExceptionHandler({ ExceptionResponse.class })
	public ResponseEntity<ErrorResponse> handleException(ExceptionResponse e) {
		LOGGER.log(Level.ERROR, "ExceptionResponse -> " + tryExceptionMsg(e) + " " + e.getMessage());
		return ResponseEntity.status(e.getError().getStatus()).body(new ErrorResponse(e, request));
	}

	@ExceptionHandler({ NamingException.class })
	public ResponseEntity<ErrorResponse> handleException(NamingException e) {

		String message = e.getMessage();
		
		LOGGER.log(Level.ERROR, "NamingException -> " + tryExceptionMsg(e) + " " + e.getMessage());
		
		if (message.contains("ENTRY_EXISTS")) {
			return ResponseEntity.status(400).body(new ErrorResponse(
					new ExceptionResponse(ETypeError.BAD_REQUEST_LDAP_USER_ALREADY_EXIST, "User already exists."),
					request));
		} else if (message.contains("WILL_NOT_PERFORM")) {
			return ResponseEntity.status(400)
					.body(new ErrorResponse(new ExceptionResponse(ETypeError.BAD_REQUEST_LDAP_WILL_NOT_PERFORM,
							"Failed to create user, not valid."), request));
		} else if (message.contains("Connection refused")) {
			return ResponseEntity.status(500).body(new ErrorResponse(
					new ExceptionResponse(ETypeError.BAD_REQUEST_LDAP_CONN_REFUSED, message), request));
		} else if (message.contains("Connect timed out")) {
			return ResponseEntity.status(500).body(new ErrorResponse(
					new ExceptionResponse(ETypeError.INTERNAL_SERVER_ERROR_LDAP_CONN_TIMED_OUT, message), request));
		} else {
			return ResponseEntity.status(400).body(new ErrorResponse(
					new ExceptionResponse(ETypeError.BAD_REQUEST, tryExceptionMsg(e) + " " + e.getMessage()), request));
		}
	}

	public String tryExceptionMsg(Exception exeception) {
		try {
			return exeception.getCause().getLocalizedMessage();
		} catch (Exception e) {
			return "";
		}
	}
}
