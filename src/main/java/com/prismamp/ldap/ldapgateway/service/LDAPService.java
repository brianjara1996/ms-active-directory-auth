package com.prismamp.ldap.ldapgateway.service;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.Hashtable;
import java.util.Iterator;
import java.util.List;
import java.util.stream.Collectors;
import java.util.stream.StreamSupport;

import javax.naming.Context;
import javax.naming.NamingEnumeration;
import javax.naming.NamingException;
import javax.naming.directory.DirContext;
import javax.naming.directory.SearchControls;
import javax.naming.directory.SearchResult;
import javax.naming.ldap.LdapContext;

import com.prismamp.ldap.ldapgateway.ldap.LdapContextFactory;
import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import com.prismamp.ldap.ldapgateway.config.AppProperties;
import com.prismamp.ldap.ldapgateway.config.AppProperties.LDAPServerConfig;
import com.prismamp.ldap.ldapgateway.factory.AbstractProfile;
import com.prismamp.ldap.ldapgateway.factory.ETypeProfile;
import com.prismamp.ldap.ldapgateway.factory.ProfileFactory;
import com.prismamp.ldap.ldapgateway.ldap.LDAPS;
import com.prismamp.ldap.ldapgateway.ldap.model.AdmConnConf;
import com.prismamp.ldap.ldapgateway.ldap.model.Group;
import com.prismamp.ldap.ldapgateway.ldap.model.Ou;
import com.prismamp.ldap.ldapgateway.ldap.model.LdapUser;
import com.prismamp.ldap.ldapgateway.model.ErrorResponse.ETypeError;
import com.prismamp.ldap.ldapgateway.model.ErrorResponse.ErrorMessage;
import com.prismamp.ldap.ldapgateway.model.ErrorResponse.ExceptionResponse;
import com.prismamp.ldap.ldapgateway.model.UserInformation;

import lombok.AllArgsConstructor;
import lombok.Getter;

@Service
public class LDAPService {

	private static Logger LOGGER = LogManager.getLogger(LDAPService.class);

	private static String INITIAL_CONTEXT_FACTORY = "com.sun.jndi.ldap.LdapCtxFactory";
	private static String SECURITY_AUTHENTICATION = "simple";
	private static int LDAP_TIMEOUT = 2500;
	private List<LDAPServerConfig> ldap_servers = new ArrayList<>();
	private HashMap<String, LDAPServerConfig> map_ldap_servers = new HashMap<>();
	private AppProperties configuration;
	private final AuditLogService auditLogService;
    private LdapContextFactory ldapContextFactory;

	public LDAPService(@Autowired AppProperties configuration, @Autowired AuditLogService auditLogService, @Autowired LdapContextFactory ldapContextFactory) {
		this.configuration = configuration;
		this.auditLogService = auditLogService;
        this.ldapContextFactory = ldapContextFactory;
		if (configuration.getLdapTimeOutMs() != null) {
			LDAP_TIMEOUT = configuration.getLdapTimeOutMs();
		}
		refreshConfigLDAP();
	}

	public void refreshConfigLDAP() {
		for (LDAPServerConfig conf : configuration.getLdapServers()) {
			ldap_servers.add(conf);
			map_ldap_servers.put(conf.getDomainName(), conf);
		}
	}

	@Getter
	@AllArgsConstructor
	public static class LDAPConnection {
		private UserInformation user;
		private boolean autenticated;
		private ExceptionResponse error;
		private String domainName;
	}

	@Getter
	public static class LDAPResponse {
		private int valid_connections = 0;
		private LDAPConnection validConnection;
		private HashMap<String, List<ErrorMessage>> errors = new HashMap<>();

		public LDAPResponse(List<LDAPConnection> connections) {
			for (LDAPConnection connection : connections) {
				if (connection.isAutenticated()) {
					valid_connections++;
					validConnection = connection;
				} else {
					errors.put(connection.getDomainName(), connection.getError().takeMessage());
				}
			}
		}

		public List<ErrorMessage> getErrorsList() {
			List<ErrorMessage> list = new ArrayList<>();
			this.errors.forEach((k, v) -> {
				list.addAll(v);
			});
			return list;
		}

	}

	public LDAPResponse auth(String username, String password, List<String> domains, ETypeProfile profile)
			throws ExceptionResponse, NamingException {
		if (domains == null)
			domains = new ArrayList<>();
		if (domains.size() == 0)
			domains.addAll(this.ldap_servers.stream().map(e -> e.getDomainName()).toList());

		List<LDAPConnection> status = new ArrayList<>();
		for (String domain : domains) {

			LDAPServerConfig user_config_server = map_ldap_servers.get(domain);

			try {
				if (user_config_server != null) {
					List<String> roles = checkAcDc(user_config_server.getUrl(), username, password,
							user_config_server.getDomainName(), profile);
					status.add(new LDAPConnection(new UserInformation(roles, username), true, null,
                            user_config_server.getDomainName()));
				}
			} catch (ExceptionResponse e) {
				status.add(new LDAPConnection(null, false, e, user_config_server.getDomainName()));
			}
		}
		if (status.size() == 0)
			throw new ExceptionResponse(ETypeError.BAD_REQUEST, "Domains not founds.");
		return new LDAPResponse(status);

	}

	@SuppressWarnings("unchecked")
	private List<String> checkAcDc(String ldap_url, String username, String password, String domain,
			ETypeProfile profile) throws ExceptionResponse, NamingException {

		LdapContext ctx = null;

		AbstractProfile profile_instance = ProfileFactory.getProfile(profile);

		profile_instance.setParameters(domain, username);

		Hashtable<String, String> env = new Hashtable<String, String>();
		env.put(Context.INITIAL_CONTEXT_FACTORY, INITIAL_CONTEXT_FACTORY);
		env.put(Context.SECURITY_AUTHENTICATION, SECURITY_AUTHENTICATION);
		env.put(Context.SECURITY_PRINCIPAL, profile_instance.getSecurityPrincipal());

		env.put(Context.SECURITY_CREDENTIALS, password);
		env.put(Context.PROVIDER_URL, ldap_url);
		env.put("com.sun.jndi.ldap.connect.timeout", String.valueOf(LDAP_TIMEOUT));

		List<String> common_name = new ArrayList<String>();

		LOGGER.log(Level.INFO, "Connect to " + ldap_url);
        ctx = this.ldapContextFactory.newInitialLdapContext(env);

		SearchControls searchControls = new SearchControls();
		searchControls.setSearchScope(SearchControls.SUBTREE_SCOPE);

		String searchFilter = profile_instance.getSearchFilter();
		String ldapSearchBase = profile_instance.getSearchBase();

		NamingEnumeration<SearchResult> results = ctx.search(ldapSearchBase, searchFilter, searchControls);
		SearchResult searchResult = null;
		while (results.hasMoreElements()) {
			searchResult = results.nextElement();
			Iterable<String> iterable = null;

			if (searchResult != null && searchResult.getAttributes() != null
					&& searchResult.getAttributes().get("memberOf") != null) {

				iterable = getIterableFromIterator(
						(Iterator<String>) searchResult.getAttributes().get("memberOf").getAll().asIterator());

				List<String> memberOf = StreamSupport.stream(iterable.spliterator(), true)
						.map(reg -> reg.split(",")[0].replace("CN=", "")).collect(Collectors.toList());

				common_name.addAll(memberOf);
			}
		}

		return common_name;
	}

	private static <T> Iterable<T> getIterableFromIterator(Iterator<T> iterator) {
		return new Iterable<T>() {
			@Override
			public Iterator<T> iterator() {
				return iterator;
			}
		};
	}

	public void createUser(AdmConnConf config, LdapUser user) throws NamingException, ExceptionResponse {
		LDAPS ldapConn = this.ldapContextFactory.createConnection(config);
		ldapConn.addUser(user, user.getOu());
		ldapConn.close();
		this.auditLogService.logAudit("CREATE", "Crear usuario: " + user.getSamAccountName(), config.getRequestUser());
	}

	public void addToGrup(AdmConnConf config, String groupDn, String userDn) throws NamingException {
		LDAPS ldapConn = this.ldapContextFactory.createConnection(config);
		ldapConn.modificationGroup(groupDn, userDn, DirContext.ADD_ATTRIBUTE);
		ldapConn.close();
		this.auditLogService.logAudit("MODIFY", "Agregar al grupo " + groupDn + " el usuario: " + userDn, config.getRequestUser());
	}

	public void removeToGrup(AdmConnConf config, String groupDn, String userDn) throws NamingException {
		LDAPS ldapConn = this.ldapContextFactory.createConnection(config);
		try {
			ldapConn.modificationGroup(groupDn, userDn, DirContext.REMOVE_ATTRIBUTE);
			this.auditLogService.logAudit("MODIFY", "Remover del grupo " + groupDn + " el usuario: " + userDn, config.getRequestUser());
		} finally {
			ldapConn.close();
		}
	}

	public void updatePassword(AdmConnConf config, String userName, String password, String userOu)
			throws NamingException, ExceptionResponse {
		LDAPS ldapConn = this.ldapContextFactory.createConnection(config);
		ldapConn.updatePassword(userName, password, userOu);
		ldapConn.close();
		this.auditLogService.logAudit("MODIFY", "Actualizar password: " + userName, config.getRequestUser());
	}

	public List<Group> getGroups(AdmConnConf config, String groupOu, int levelSearch, String groupName, Boolean withUsers) throws NamingException {
		LDAPS ldapConn = this.ldapContextFactory.createConnection(config);
		try {
			List<Group> groups = ldapConn.getGroups(groupOu, levelSearch, groupName, withUsers != null && withUsers);
			this.auditLogService.logAudit("INFO", "Obtener grupos", config.getRequestUser());
			return groups;
		} finally {
			ldapConn.close();
		}
	}

	public void enableDisableUser(AdmConnConf config, String userName, String ou, boolean enable)
			throws NamingException {
		LDAPS ldapConn = this.ldapContextFactory.createConnection(config);
		ldapConn.enableDisableUser(userName, ou, enable);
		ldapConn.close();
		this.auditLogService.logAudit("MODIFY", "Habilitar o deshabilitar usuario: " + userName, config.getRequestUser());
	}

	public List<LdapUser> getUsers(AdmConnConf config, String ou, String username) throws NamingException {
		LDAPS ldapConn = this.ldapContextFactory.createConnection(config);
		try {
			List<LdapUser> collect = ldapConn.getUsers(ou, username).stream().filter(u -> !u.getCn().equals(config.getUserName()))
					.collect(Collectors.toList());
			this.auditLogService.logAudit("INFO", "Obtener usuario " + username, config.getRequestUser());
			return collect;
		} finally {
			ldapConn.close();
		}

	}
	
	public LdapUser getUser(AdmConnConf config, String ou, String sAMAccountName) throws NamingException {
		LDAPS ldapConn = this.ldapContextFactory.createConnection(config);
		try {
			LdapUser user = ldapConn.getUser(ou, sAMAccountName);
			this.auditLogService.logAudit("INFO", "Obtener usuario por account " + sAMAccountName, config.getRequestUser());
			return user;
		} finally {
			ldapConn.close();
		}

	}
	
	public List<LdapUser> getUsers(AdmConnConf config, List<String> distinguishedNames) throws NamingException {
		LDAPS ldapConn = this.ldapContextFactory.createConnection(config);
		try {
			List<LdapUser> users = ldapConn.getUsers(distinguishedNames);
			this.auditLogService.logAudit("INFO", "Obtener usuario por " + distinguishedNames, config.getRequestUser());
			return users;
		} finally {
			ldapConn.close();
		}
	}

	public List<Ou> getOus(AdmConnConf config, String ou, Boolean withUsers) throws NamingException {
		LDAPS ldapConn = this.ldapContextFactory.createConnection(config);
		try {
			return ldapConn.getOus(ou, (withUsers != null && withUsers) ? true : false);
		} finally {
			ldapConn.close();
		}
	}

	public List<LdapUser> getUsersByGroup(AdmConnConf config, String securityGroup, String ou, Integer levelSearch) throws NamingException {
		LDAPS ldapConn = this.ldapContextFactory.createConnection(config);
		try {
			List<LdapUser> usersByGroup = ldapConn.findUsersByGroup(securityGroup, ou, levelSearch);
			this.auditLogService.logAudit("INFO", "Obtener usuarios por grupo " + securityGroup, config.getRequestUser());
			return usersByGroup;
		} finally {
			ldapConn.close();
		}
	}

	public void unlockUser(AdmConnConf config, String ou, String sAMAccountName) throws NamingException {
		LDAPS ldapConn = this.ldapContextFactory.createConnection(config);
		try {
			ldapConn.unlockUser(ou, sAMAccountName);
			this.auditLogService.logAudit("MODIFY", "Desbloquear usuario: " + sAMAccountName, config.getRequestUser());
		} finally {
			ldapConn.close();
		}
	}

	public void updateUserAttributes(AdmConnConf config, String userName, String ou, String givenName, String sn,
			String mail, String dni) throws NamingException {
		LDAPS ldapConn = this.ldapContextFactory.createConnection(config);
		try {
			String displayName = null;
			if (givenName != null && sn != null) {
				displayName = givenName + " " + sn;
			}
			ldapConn.updateUserAttributes(userName, ou, givenName, sn, mail, displayName, dni);
			this.auditLogService.logAudit("MODIFY", "Actualizar atributos usuario: " + userName, config.getRequestUser());
		} finally {
			ldapConn.close();
		}
	}

}
