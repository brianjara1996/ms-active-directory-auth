package com.prismamp.ldap.ldapgateway.controllers;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.naming.NamingException;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import com.google.gson.Gson;
import com.prismamp.ldap.ldapgateway.controller.dto.PostAuthResponse;
import com.prismamp.ldap.ldapgateway.controller.dto.PostLdapUserRequest;
import com.prismamp.ldap.ldapgateway.controller.dto.PostLdapUserResponse;
import com.prismamp.ldap.ldapgateway.factory.ETypeProfile;
import com.prismamp.ldap.ldapgateway.ldap.model.AdmConnConf;
import com.prismamp.ldap.ldapgateway.ldap.model.EGroupAction;
import com.prismamp.ldap.ldapgateway.ldap.model.GetGroupResponse;
import com.prismamp.ldap.ldapgateway.ldap.model.GetOuResponse;
import com.prismamp.ldap.ldapgateway.ldap.model.GetUserFindResponse;
import com.prismamp.ldap.ldapgateway.ldap.model.GetUserResponse;
import com.prismamp.ldap.ldapgateway.model.EValid;
import com.prismamp.ldap.ldapgateway.model.ErrorResponse.ETypeError;
import com.prismamp.ldap.ldapgateway.model.ErrorResponse.ExceptionResponse;
import com.prismamp.ldap.ldapgateway.model.UserInformation;
import com.prismamp.ldap.ldapgateway.service.LDAPService;
import com.prismamp.ldap.ldapgateway.service.LDAPService.LDAPResponse;
import com.prismamp.ldap.ldapgateway.service.TokenService.Credentials;

import io.micrometer.common.lang.Nullable;

@RestController
@RequestMapping("/ldap")
public class LdapController extends AuthController {

	private static Logger LOGGER = Logger.getLogger(LdapController.class.getName());

	@Autowired
	private LDAPService ldapService;

	@PostMapping(path = "/auth", produces = MediaType.APPLICATION_JSON_VALUE)
	@ResponseStatus(code = HttpStatus.CREATED)
	PostAuthResponse postAuth(@RequestHeader(HttpHeaders.AUTHORIZATION) String authorization,
			@Nullable @RequestHeader("Scope") String scope, @Nullable @RequestHeader("Domain") List<String> domains,
			@Nullable @RequestHeader("Valid-All") Boolean validAll,
			@Nullable @RequestHeader("Type-Profile") ETypeProfile typeProfile)
			throws ExceptionResponse, NamingException {

		LOGGER.log(Level.FINE, scope);
		LOGGER.log(Level.FINE, domains != null ? domains.toString() : "null");
		LOGGER.log(Level.FINE, validAll != null ? validAll.toString() : "null");

		List<String> groups = scope != null
				? Arrays.asList(scope.split("[,]")).stream().map(e -> e.trim()).filter(e -> !e.equals("")).toList()
				: new ArrayList<>();

		Credentials credentials = token_service.getCredentialesFromBasicAuth(authorization);
		if (credentials == null)
			throw new ExceptionResponse(ETypeError.BAD_REQUEST, "Invalid format credentials.");

		LDAPResponse responses = ldapService.auth(credentials.getUsername(), credentials.getPassword(), domains,
				(typeProfile == null) ? ETypeProfile.TYPE1 : typeProfile);

		if (responses.getValid_connections() > 0) {
			HashMap<String, EValid> validGroups = new HashMap<>();

			UserInformation userData = responses.getValidConnection().getUser();

			if (groups != null)
				for (String groupName : groups)
					validGroups.put(groupName,
							userData.getGroups().contains(groupName) ? EValid.VALID : EValid.INVALID);

			if (validAll == null || validAll)
				if (!validGroups.entrySet().stream().allMatch(e -> EValid.VALID.equals(e.getValue())))
					throw new ExceptionResponse(ETypeError.FORBIDDEN, "Does not have the requested permissions.");

			return new PostAuthResponse(token_service.generateToken(userData, validGroups), validGroups,
					userData.getGroups(), responses.getErrors().size() > 0 ? responses.getErrors() : null,
					userData.getUsername());
		} else {
			throw new ExceptionResponse(responses.getErrorsList());
		}

	}

	private AdmConnConf getConfigurationUR(String authorization) throws ExceptionResponse {
		try {
			String strConfiguration = new String(Base64.getDecoder().decode(authorization));
			AdmConnConf configuration = new Gson().fromJson(strConfiguration, AdmConnConf.class);
			if (configuration == null || configuration.getRequestUser() == null ||
                    configuration.getRequestUser().getUsername() == null ||
                    configuration.getRequestUser().getApplicationCode() == null ) {
				throw new ExceptionResponse(ETypeError.BAD_REQUEST, "The request origin information can't be null.");
			}
			return configuration;
		} catch (Exception e) {
			throw new ExceptionResponse(ETypeError.BAD_REQUEST, "Invalid token Authorization with configuration.");
		}

	}

	private AdmConnConf getConfiguration(String authorization) throws ExceptionResponse {
		try {
			String strConfiguration = new String(Base64.getDecoder().decode(authorization));
			return new Gson().fromJson(strConfiguration, AdmConnConf.class);
		} catch (Exception e) {
			throw new ExceptionResponse(ETypeError.BAD_REQUEST, "Invalid token Authorization with configuration.");
		}

	}

	@GetMapping(path = "/user", produces = MediaType.APPLICATION_JSON_VALUE)
	@ResponseStatus(code = HttpStatus.OK)
	GetUserResponse gettUser(@RequestHeader(HttpHeaders.AUTHORIZATION) String authorization,
			@RequestParam(value = "OU", required = false) String ou,
			@RequestParam(value = "username", required = false) String username,
			@RequestParam(value = "distinguishedName", required = false) List<String> distinguishedName)
			throws ExceptionResponse, NamingException {
		if (distinguishedName == null) {
			if (ou == null) {
				throw new ExceptionResponse(ETypeError.BAD_REQUEST, "OU param is required.");
			}
			return new GetUserResponse(ldapService.getUsers(getConfigurationUR(authorization), ou, username));
		} else {
			return new GetUserResponse(ldapService.getUsers(getConfigurationUR(authorization), distinguishedName));
		}
	}

	@GetMapping(path = "/user/find", produces = MediaType.APPLICATION_JSON_VALUE)
	@ResponseStatus(code = HttpStatus.OK)
	GetUserResponse gettUserFind(@RequestHeader(HttpHeaders.AUTHORIZATION) String authorization,
			@RequestParam(value = "groupName", required = false) String groupName,
			@RequestParam(value = "OU", required = false) String ou,
			@RequestParam(value = "levelSearch", required = false) Integer levelSearch)
			throws ExceptionResponse, NamingException {

		return new GetUserResponse(
				ldapService.getUsersByGroup(getConfigurationUR(authorization), groupName, ou, levelSearch));
	}

	@GetMapping(path = "/user/{sAMAccountName}", produces = MediaType.APPLICATION_JSON_VALUE)
	@ResponseStatus(code = HttpStatus.OK)
	GetUserFindResponse gettUser(@RequestHeader(HttpHeaders.AUTHORIZATION) String authorization,
			@RequestParam(value = "OU", required = false) String ou,
			@PathVariable("sAMAccountName") String sAMAccountName,
			@RequestParam(value = "userEncoded", required = false) Boolean userEncoded)
			throws ExceptionResponse, NamingException {
		String userName = "";
		if (userEncoded != null && userEncoded) {
			try {
				userName = new String(Base64.getDecoder().decode(sAMAccountName));
			} catch (Exception e) {
				throw new ExceptionResponse(ETypeError.BAD_REQUEST, "Invalid b64 encode.");
			}
		} else {
			userName = sAMAccountName;
		}

		return new GetUserFindResponse(ldapService.getUser(getConfigurationUR(authorization), ou, userName));

	}

	@PostMapping(path = "/user", produces = MediaType.APPLICATION_JSON_VALUE)
	@ResponseStatus(code = HttpStatus.CREATED)
	PostLdapUserResponse postUser(@RequestHeader(HttpHeaders.AUTHORIZATION) String authorization,
			@RequestBody PostLdapUserRequest body) throws ExceptionResponse, NamingException {

		Pattern pat = Pattern.compile("^(?=.*[0-9])(?=.*[a-z])(?=.*[A-Z])(?=.*\\W)(?!.* ).{8,25}$");

		Matcher matcher = pat.matcher(body.getUserData().getPassword());

		if (!matcher.find()) {
			throw new ExceptionResponse(ETypeError.BAD_REQUEST_LDAP_INVALID_PASS,
					"The password must contain at least one digit, one lowercase letter, one uppercase letter, one special character, no spaces and be a minimum of 8 characters.");
		}

		ldapService.createUser(getConfigurationUR(authorization), body.getUser());

		return new PostLdapUserResponse("ok");
	}

	@PutMapping(path = "/user", produces = MediaType.APPLICATION_JSON_VALUE)
	@ResponseStatus(code = HttpStatus.OK)
	PostLdapUserResponse putUser(@RequestHeader(HttpHeaders.AUTHORIZATION) String authorization,
			@RequestBody PostLdapUserRequest body) throws ExceptionResponse, NamingException {
		AdmConnConf configuration = getConfigurationUR(authorization);
		String ou = String.join(",", Arrays.asList(body.getUserData().getOu().split(",")).stream().filter(f->!f.contains("CN=")).toList());
		if (body.getUserData().getPassword() != null) {
			ldapService.updatePassword(configuration, body.getUserData().getUserName(),
					body.getUserData().getPassword(), ou);
		}
		if (body.getUserData().getEnable() != null) {
			ldapService.enableDisableUser(configuration, body.getUserData().getUserName(),
					ou, body.getUserData().getEnable());
		}
		if(body.getUserData().getUnlock()!= null && body.getUserData().getUnlock()) {
			ldapService.unlockUser(configuration, ou , body.getUserData().getUserName());
		}
		if (body.getUserData().getGivenName() != null || body.getUserData().getSn() != null
				|| body.getUserData().getEmail() != null || body.getUserData().getDni() != null) {
			ldapService.updateUserAttributes(configuration, body.getUserData().getUserName(), ou,
					body.getUserData().getGivenName(), body.getUserData().getSn(),
					body.getUserData().getEmail(), body.getUserData().getDni());
		}
		return new PostLdapUserResponse("ok");
	}
	
	@GetMapping(path = "/group", produces = MediaType.APPLICATION_JSON_VALUE)
	@ResponseStatus(code = HttpStatus.OK)
	GetGroupResponse getGroup(@RequestHeader(HttpHeaders.AUTHORIZATION) String authorization,
			@RequestParam("OU") String ou, @RequestParam(value = "levelSearch", required = false) Integer levelSearch,
			@RequestParam(value = "groupName", required = false) String groupName,
			@RequestParam(value = "withUsers", required = false, defaultValue = "false") Boolean withUsers)
			throws ExceptionResponse, NamingException {

		int level = levelSearch != null && levelSearch >= 0 && levelSearch <= 2 ? levelSearch : 2;
		return new GetGroupResponse(
				ldapService.getGroups(getConfigurationUR(authorization), ou, level, groupName, withUsers));
	}

	@PutMapping(path = "/group", produces = MediaType.APPLICATION_JSON_VALUE)
	@ResponseStatus(code = HttpStatus.OK)
	PostLdapUserResponse putGroup(@RequestHeader(HttpHeaders.AUTHORIZATION) String authorization,
			@RequestParam("action") EGroupAction action, @RequestParam("groupDn") String groupDn,
			@RequestParam("userDn") String userDn) throws ExceptionResponse, NamingException {

		AdmConnConf configuration = getConfigurationUR(authorization);
		switch (action) {
		case ADD: {
			ldapService.addToGrup(configuration, groupDn, userDn);
			break;
		}
		case DELETE: {
			ldapService.removeToGrup(configuration, groupDn, userDn);
			break;
		}
		default:
			throw new IllegalArgumentException("Unexpected value: " + action);
		}

		return new PostLdapUserResponse("ok");
	}

	@GetMapping(path = "/ou", produces = MediaType.APPLICATION_JSON_VALUE)
	@ResponseStatus(code = HttpStatus.OK)
	GetOuResponse getOu(@RequestHeader(HttpHeaders.AUTHORIZATION) String authorization, @RequestParam("OU") String ou,
			@RequestParam(value = "WithUsers", required = false, defaultValue = "false") Boolean withUsers)
			throws ExceptionResponse, NamingException {
		return new GetOuResponse(ldapService.getOus(getConfiguration(authorization), ou, withUsers));
	}

}
