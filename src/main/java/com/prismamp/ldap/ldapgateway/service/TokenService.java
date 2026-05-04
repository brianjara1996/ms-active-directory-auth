package com.prismamp.ldap.ldapgateway.service;

import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import com.prismamp.ldap.ldapgateway.config.AppProperties;
import com.prismamp.ldap.ldapgateway.model.EValid;
import com.prismamp.ldap.ldapgateway.model.UserInformation;

import io.jsonwebtoken.Jwt;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.io.Decoders;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.Setter;

@Service
public class TokenService {

	private static Logger LOGGER = LogManager.getLogger(LDAPService.class);
	public static SignatureAlgorithm JWT_ALGORITHM = SignatureAlgorithm.HS256;

	@Autowired
	private AppProperties configuration;

	@Getter
	@Setter
	@AllArgsConstructor
	public class Credentials {
		private String username;
		private String password;
	}

	public Credentials getCredentialesFromBasicAuth(String basic_auth) {
		if (basic_auth != null) {
			byte[] decodedBytes = Base64.getDecoder()
					.decode(basic_auth.replace("Basic ", "").replace("basic", "").strip());
			String[] credentials = new String(decodedBytes).split("[:]");
			if (credentials.length == 2)
				return new Credentials(credentials[0], credentials[1]);
			else
				return null;
		} else {
			return null;
		}
	}

	@Getter
	@Setter
	@AllArgsConstructor
	public class Token {
		String bearer;
		Long expiration_time;
		Long create_at;
	}

	public Token generateToken(UserInformation user, HashMap<String, EValid> inputGroupsToValid) {
		LocalDateTime now = LocalDateTime.now();
		ZoneId zone = ZoneId.systemDefault();

		Date create_at = Date.from(now.atZone(zone).toInstant());

		String jwtToken = null;
		try {

			Mac sha256_HMAC = Mac.getInstance(JWT_ALGORITHM.getJcaName());
			SecretKeySpec key = new SecretKeySpec(Decoders.BASE64.decode(configuration.getSecretJwt()),
					JWT_ALGORITHM.getJcaName());
			sha256_HMAC.init(key);

			List<String> validGroups = (inputGroupsToValid != null)
					? inputGroupsToValid.entrySet().stream().filter(e -> EValid.VALID.equals(e.getValue()))
							.map(Map.Entry::getKey).toList()
					: new ArrayList<>();

			jwtToken = Jwts.builder().claim("validGroups", validGroups)
					.claim("groups",
							(user != null && user.getGroups() != null) ? user.getGroups() : new ArrayList<String>())
					.setSubject((user != null) ? user.getUsername() : "Default").setId(UUID.randomUUID().toString())
					.setIssuedAt(create_at)
					.setExpiration(Date.from(
							now.plus(configuration.getTokenExpiration(), ChronoUnit.SECONDS).atZone(zone).toInstant()))
					.signWith(key, JWT_ALGORITHM).compact();

		} catch (Exception e) {
			LOGGER.error(e.getMessage(), e);
		}

		return new Token(jwtToken, configuration.getTokenExpiration(), create_at.toInstant().toEpochMilli() / 1000);
	}

	@Getter
	@AllArgsConstructor
	public class ValidToken {
		private boolean isValid;
		private Map<String, Object> content;
	}
		
	public ValidToken verifyToken(String bearer) {
		try {
			byte[] secret = Decoders.BASE64.decode(configuration.getSecretJwt());
			Jwt<?, Map<String, Object>> jwt = Jwts.parserBuilder().setSigningKey(secret).build()
					.parse(bearer.replace("Bearer ", "").replace("bearer ", ""));

			return new ValidToken(true, jwt.getBody());
		} catch (Exception e) {
			LOGGER.error(e.getMessage(), e);
			return new ValidToken(false, null);
		}
	}
}
