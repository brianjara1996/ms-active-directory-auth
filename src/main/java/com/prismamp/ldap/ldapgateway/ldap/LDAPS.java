package com.prismamp.ldap.ldapgateway.ldap;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Hashtable;
import java.util.List;

import javax.naming.Context;
import javax.naming.NamingEnumeration;
import javax.naming.NamingException;
import javax.naming.directory.Attribute;
import javax.naming.directory.Attributes;
import javax.naming.directory.BasicAttribute;
import javax.naming.directory.BasicAttributes;
import javax.naming.directory.DirContext;
import javax.naming.directory.InitialDirContext;
import javax.naming.directory.ModificationItem;
import javax.naming.directory.SearchControls;
import javax.naming.directory.SearchResult;

import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import com.prismamp.ldap.ldapgateway.ldap.model.Group;
import com.prismamp.ldap.ldapgateway.ldap.model.LdapGroup;
import com.prismamp.ldap.ldapgateway.ldap.model.LdapUser;
import com.prismamp.ldap.ldapgateway.ldap.model.Ou;
import com.prismamp.ldap.ldapgateway.model.ErrorResponse.ExceptionResponse;
import com.prismamp.ldap.ldapgateway.model.Member;

public class LDAPS {

	private static Logger LOGGER = LogManager.getLogger(LDAPS.class);
	private static int LDAP_TIMEOUT = 2500;

	private final String DISABLE_ENDPOINT_IDENTIFICATION_KEY = "com.sun.jndi.ldap.object.disableEndpointIdentification";

	private InitialDirContext connection;

	public LDAPS(LdapContextFactory ldapContextFactory, String host, int port, boolean ssl, String username, String password,
			boolean disableEndpointIdentification) throws NamingException {
		int timeout = LDAP_TIMEOUT;
		try {
			timeout = Integer.valueOf(System.getenv("LDAP_TIMEOUT"));
		} catch (Exception e) {
			LOGGER.log(Level.ERROR, "Error in load env var LDAP -> " + e.getLocalizedMessage());
		}

		if (disableEndpointIdentification && System.getProperty(DISABLE_ENDPOINT_IDENTIFICATION_KEY) == null) {
			System.setProperty(DISABLE_ENDPOINT_IDENTIFICATION_KEY, "true");
		}

		Hashtable<String, String> env = new Hashtable<String, String>();
		env.put(Context.INITIAL_CONTEXT_FACTORY, "com.sun.jndi.ldap.LdapCtxFactory");

		String url = (ssl ? "ldaps" : "ldap") + "://" + host + ":" + port;

		env.put(Context.PROVIDER_URL, url);
		
		env.put(Context.SECURITY_AUTHENTICATION, "simple");
		env.put(Context.SECURITY_PRINCIPAL, username);
		env.put(Context.SECURITY_CREDENTIALS, password);	
		
		env.put(Context.REFERRAL, "follow");
		
		env.put("com.sun.jndi.ldap.connect.timeout", String.valueOf(timeout));
		env.put("com.sun.jndi.ldap.read.timeout", String.valueOf(timeout));
		if (ssl) {
			env.put("java.naming.ldap.factory.socket", SSLSocketFactoryCustom.class.getName());
		}

		connection = ldapContextFactory.newInitialDirContext(env);
		LOGGER.log(Level.INFO, "Connection established: " + url);

	}

	public void addUser(LdapUser user, String OUSearchBase) throws NamingException, ExceptionResponse {
		BasicAttributes container = new BasicAttributes();

		HashMap<String, Object> attributes = user.internalAttributes();

		for (String attr : attributes.keySet()) {
			BasicAttribute basic = new BasicAttribute(attr, attributes.get(attr));
			container.put(basic);
		}

		BasicAttribute attribute = new BasicAttribute("objectClass");
		attribute.add("top");
		attribute.add("person");
		attribute.add("organizationalPerson");
		attribute.add("user");
		container.put(attribute);

		connection.createSubcontext(user.getDistinguishedName(), container);
		LOGGER.log(Level.INFO, "User " + user.getCn() + " Added Successfully");

		updatePassword(user.getCn(), user.getPassword(), OUSearchBase, true);
	}

	public void updatePassword(String username, String password, String OUSearchBase)
			throws NamingException, ExceptionResponse {
		updatePassword(username, password, OUSearchBase, false);
	}

	public List<Group> getGroups(String groupOu, int sc, String groupName, boolean withUsers) throws NamingException {
		SearchControls searchCtls = new SearchControls();
		searchCtls.setSearchScope(sc);

		String searchFilter = "(&(objectClass=group)"
				+ (groupName != null && !groupName.equals("") ? "(cn=" + groupName + ")" : "") + ")";

		// Search for objects using the filter
		// Example: OUSearchBase="DC=net02,DC=com,DC=ar"
		NamingEnumeration<SearchResult> answer = connection.search(groupOu, searchFilter, searchCtls);

		SearchResult sr = null;
		List<Group> groups = new ArrayList<>();

		while (answer.hasMore()) {
			sr = answer.next();
			Attributes attrs = sr.getAttributes();
			String sAMAccountName = (String) attrs.get("sAMAccountName").get();
			String distinguishedName = (String) attrs.get("distinguishedName").get();

			List<Member> membersList = new ArrayList<>();
			Attribute memberAttribute = attrs.get("member");
			if (memberAttribute != null) {
				NamingEnumeration<?> members = memberAttribute.getAll();

				while (members != null && members.hasMore()) {
					membersList.add(new Member((String) members.next()));
				}
			}

			List<LdapUser> memberUsers = null;
			if (withUsers && membersList.size() > 0) {
				memberUsers = getUsers(membersList.stream().map(m -> m.getDistinguishedName()).toList());
			}

			groups.add(new Group(sAMAccountName, distinguishedName, membersList, memberUsers));
		}
		return groups;
	}

	private void updatePassword(String userName, String newPassword, String OUSearchBase, boolean fristTime)
			throws NamingException, ExceptionResponse {

		SearchControls searchCtls = new SearchControls();
		searchCtls.setSearchScope(SearchControls.SUBTREE_SCOPE);
		String searchFilter = "(&(objectClass=user)(sAMAccountName=" + userName + "))";
		// Example: OUSearchBase="DC=net02,DC=com,DC=ar"
		NamingEnumeration<SearchResult> answer = connection.search(OUSearchBase, searchFilter, searchCtls);

		SearchResult sr = null;
		int counterSearch = 0;
		while (answer.hasMore()) {
			sr = answer.next();
			if (sr.getAttributes().get("sAMAccountName").get().equals(userName)) {
				counterSearch = 1;
				break;
			}
		}

		if (sr == null || counterSearch != 1) {
			throw new NamingException("User not found");
		}

        byte[] newUnicodePassword = ("\"" + newPassword + "\"").getBytes(StandardCharsets.UTF_16LE);
		// set password is a ldap modfy operation
		ModificationItem[] mods = new ModificationItem[fristTime ? 2 : 1];
		mods[0] = new ModificationItem(DirContext.REPLACE_ATTRIBUTE,
				new BasicAttribute("unicodePwd", newUnicodePassword));
		if (fristTime) {
			mods[1] = new ModificationItem(DirContext.REPLACE_ATTRIBUTE,
					new BasicAttribute("userAccountControl", "66048"));

		}

		String distinguishedName = (String) sr.getAttributes().get("distinguishedName").get();
		connection.modifyAttributes(distinguishedName, mods);

	}

	public void enableDisableUser(String userName, String ou, boolean enable) throws NamingException {
		SearchControls searchCtls = new SearchControls();
		searchCtls.setSearchScope(SearchControls.SUBTREE_SCOPE);
		String searchFilter = "(&(objectClass=user)(sAMAccountName=" + userName + "))";
		NamingEnumeration<SearchResult> answer = connection.search(ou, searchFilter, searchCtls);

		SearchResult sr = null;
		int counterSearch = 0;
		while (answer.hasMore()) {
			sr = answer.next();
			if (sr.getAttributes().get("sAMAccountName").get().equals(userName)) {
				counterSearch = 1;
				break;
			}
		}

		if (sr == null || counterSearch != 1) {
			throw new NamingException("User not found");
		}

		ModificationItem[] mods = new ModificationItem[1];
		mods[0] = new ModificationItem(DirContext.REPLACE_ATTRIBUTE,
				new BasicAttribute("accountExpires", enable ? "0" : "1"));

		String distinguishedName = (String) sr.getAttributes().get("distinguishedName").get();

		connection.modifyAttributes(distinguishedName, mods);

	}

	public void updateUserAttributes(String userName, String ou, String givenName, String sn, String mail,
			String displayName, String dni) throws NamingException {
		SearchControls searchCtls = new SearchControls();
		searchCtls.setSearchScope(SearchControls.SUBTREE_SCOPE);
		String searchFilter = "(&(objectClass=user)(sAMAccountName=" + userName + "))";
		NamingEnumeration<SearchResult> answer = connection.search(ou, searchFilter, searchCtls);

		SearchResult sr = null;
		while (answer.hasMore()) {
			sr = answer.next();
			if (sr.getAttributes().get("sAMAccountName").get().equals(userName)) {
				break;
			}
		}

		if (sr == null) {
			throw new NamingException("User not found");
		}

		List<ModificationItem> mods = new ArrayList<>();
		addReplaceModIfPresent(mods, "givenName", givenName);
		addReplaceModIfPresent(mods, "sn", sn);
		addReplaceModIfPresent(mods, "mail", mail);
		addReplaceModIfPresent(mods, "displayName", displayName);
		addReplaceModIfPresent(mods, "description", dni);

		if (mods.isEmpty()) {
			return;
		}

		String distinguishedName = (String) sr.getAttributes().get("distinguishedName").get();
		connection.modifyAttributes(distinguishedName, mods.toArray(new ModificationItem[0]));
	}

	private void addReplaceModIfPresent(List<ModificationItem> mods, String attributeName, String value) {
		if (value != null) {
			mods.add(new ModificationItem(DirContext.REPLACE_ATTRIBUTE, new BasicAttribute(attributeName, value)));
		}
	}

	public void modificationGroup(String groupDn, String userDn, int action) {

		ModificationItem[] roleMods = new ModificationItem[] {
				new ModificationItem(action, new BasicAttribute("member", userDn)) };
		try {
			connection.modifyAttributes(groupDn, roleMods);
		} catch (NamingException e) {
			LOGGER.log(Level.ERROR, "ERROR when trying to create the context");
			LOGGER.log(Level.ERROR, e.getLocalizedMessage());
		}
	}

	public List<LdapUser> getUsers(String userOu, String username) throws NamingException {
		SearchControls searchCtls = new SearchControls();
		searchCtls.setSearchScope(SearchControls.SUBTREE_SCOPE);
		String searchFilter = null;
		if (username != null) {
			searchFilter = "(&(objectClass=user)(sAMAccountName=" + username + "))";
		} else {
			searchFilter = "(&(objectClass=user))";
		}

		NamingEnumeration<SearchResult> answer = connection.search(userOu, searchFilter, searchCtls);

		List<LdapUser> users = new ArrayList<>();

		while (answer.hasMore()) {
			Attributes attrs = answer.next().getAttributes();
			users.add(new LdapUser(attrs));
		}
		return users;

	}

	private String getDcBase(String distinguishedName) {
		List<String> dcs = new ArrayList<>();
		for (String dc : distinguishedName.split(",")) {
			if (dc.contains("DC=") || dc.contains("OU=")) {
				dcs.add(dc);
			}
		}
		return String.join(",", dcs);
	}

	public List<LdapUser> getUsers(List<String> distinguishedNames) throws NamingException {
		SearchControls searchCtls = new SearchControls();
		searchCtls.setSearchScope(SearchControls.SUBTREE_SCOPE);
		String searchFilter = null;
		List<LdapUser> users = new ArrayList<>();

		for (String distinguishedName : distinguishedNames) {
			searchFilter = "(&(objectClass=user)(distinguishedName=" + distinguishedName + "))";
			String dc = getDcBase(distinguishedName);
			NamingEnumeration<SearchResult> answer = connection.search(dc, searchFilter, searchCtls);

			while (answer.hasMore()) {
				Attributes attrs = answer.next().getAttributes();
				users.add(new LdapUser(attrs));
			}
		}

		return users;
	}

	public List<Ou> getOus(String ou, boolean withUsers) throws NamingException {
		SearchControls searchCtls = new SearchControls();
		searchCtls.setSearchScope(SearchControls.ONELEVEL_SCOPE);
		String searchFilter = null;

		searchFilter = "(&(objectClass=organizationalUnit))";

		NamingEnumeration<SearchResult> answer = connection.search(ou, searchFilter, searchCtls);

		List<Ou> ous = new ArrayList<>();

		while (answer.hasMore()) {
			Attributes attrs = answer.next().getAttributes();
			List<LdapUser> users = (withUsers) ? getUsers((String) attrs.get("distinguishedName").get(), null) : null;

			ous.add(new Ou(attrs, users));
		}
		return ous;
	}

	public void close() {
		try {
			this.connection.close();
		} catch (NamingException e) {
			LOGGER.log(Level.INFO, "Cannot close connection LDAP: " + e.getLocalizedMessage());
		}
	}

	public LdapUser getUser(String ou, String sAMAccountName) throws NamingException {
		SearchControls searchCtls = new SearchControls();
		searchCtls.setSearchScope(SearchControls.SUBTREE_SCOPE);
		String searchFilter = "(&(objectClass=user)(sAMAccountName=" + sAMAccountName + "))";

		NamingEnumeration<SearchResult> answer = connection.search(ou, searchFilter, searchCtls);

		LdapUser user = null;

		while (answer.hasMore()) {
			Attributes attrs = answer.next().getAttributes();
			user = new LdapUser(attrs);
		}
		return user;
	}
	
	public LdapGroup findGroup(String groupName, String ou, Integer levelSearch) throws NamingException {
		
		SearchControls searchCtls = new SearchControls();
		searchCtls.setSearchScope(levelSearch != null && levelSearch >= 0 && levelSearch <= 2  ? levelSearch : 2 );
		String searchFilter = "(&(objectClass=group)(cn="+groupName+"))";

		NamingEnumeration<SearchResult> answer = connection.search(ou, searchFilter, searchCtls);

		LdapGroup group = null;

		while (answer.hasMore()) {
			Attributes attrs = answer.next().getAttributes();
			group = new LdapGroup(attrs);
		}
		return group;

	}

	public List<LdapUser> findUsersByGroup(String securityGroup, String ou, Integer levelSearch) throws NamingException {
		List<LdapUser> users = new ArrayList<>();
		LdapGroup group = findGroup(securityGroup, ou, levelSearch); 
		if(group != null && group.getMemberOf() != null) {
			users = getUsers(group.getMemberOf().stream().map(m->m.getCn()).toList()); 
		}		
		return users;
	}

	public void unlockUser(String ou, String sAMAccountName) throws NamingException {
		SearchControls searchCtls = new SearchControls();
		searchCtls.setSearchScope(SearchControls.SUBTREE_SCOPE);
		String searchFilter = "(&(objectClass=user)(sAMAccountName=" + sAMAccountName + "))";
		NamingEnumeration<SearchResult> answer = connection.search(ou, searchFilter, searchCtls);

		SearchResult sr = null;
		int counterSearch = 0;
		while (answer.hasMore()) {
			sr = answer.next();
			if (sr.getAttributes().get("sAMAccountName").get().equals(sAMAccountName)) {
				counterSearch = 1;
				break;
			}
		}

		if (sr == null || counterSearch != 1) {
			throw new NamingException("User not found");
		}

		ModificationItem[] mods = new ModificationItem[1];
		mods[0] = new ModificationItem(DirContext.REPLACE_ATTRIBUTE,
				new BasicAttribute("lockoutTime", "0"));		

		String distinguishedName = (String) sr.getAttributes().get("distinguishedName").get();

		connection.modifyAttributes(distinguishedName, mods);
	}

}
