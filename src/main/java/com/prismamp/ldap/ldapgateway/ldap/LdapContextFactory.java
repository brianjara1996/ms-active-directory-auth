package com.prismamp.ldap.ldapgateway.ldap;

import com.prismamp.ldap.ldapgateway.ldap.model.AdmConnConf;
import org.springframework.stereotype.Component;

import javax.naming.NamingException;
import javax.naming.directory.InitialDirContext;
import javax.naming.ldap.InitialLdapContext;
import java.util.Hashtable;

@Component
public class LdapContextFactory {

    public InitialLdapContext newInitialLdapContext(Hashtable<String, String> env) throws NamingException {
        return new InitialLdapContext(env, null);
    }

    public InitialDirContext newInitialDirContext(Hashtable<String, String> env) throws NamingException {
        return new InitialDirContext(env);
    }

    public LDAPS createConnection(AdmConnConf config) throws NamingException {
        return new LDAPS(this, config.getHost(), config.getPort(), config.isSsl(), config.getUserName(), config.getPassword(),
                config.isDisableEndpointIdentification());
    }

}
