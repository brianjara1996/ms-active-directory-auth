package com.prismamp.ldap.ldapgateway.service;

import com.prismamp.ldap.ldapgateway.config.AppProperties;
import com.prismamp.ldap.ldapgateway.factory.ETypeProfile;
import com.prismamp.ldap.ldapgateway.ldap.LDAPS;
import com.prismamp.ldap.ldapgateway.ldap.LdapContextFactory;
import com.prismamp.ldap.ldapgateway.ldap.model.AdmConnConf;
import com.prismamp.ldap.ldapgateway.ldap.model.Group;
import com.prismamp.ldap.ldapgateway.ldap.model.LdapUser;
import com.prismamp.ldap.ldapgateway.ldap.model.Ou;
import com.prismamp.ldap.ldapgateway.model.ErrorResponse;
import com.prismamp.ldap.ldapgateway.model.UserInformation;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentMatchers;

import javax.naming.NamingEnumeration;
import javax.naming.NamingException;
import javax.naming.directory.BasicAttribute;
import javax.naming.directory.BasicAttributes;
import javax.naming.directory.DirContext;
import javax.naming.directory.SearchControls;
import javax.naming.directory.SearchResult;
import javax.naming.ldap.InitialLdapContext;
import java.util.Hashtable;
import java.util.List;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.anyString;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.times;

public class LDAPServiceTests {

    private AppProperties configuration;

    private AuditLogService auditLogService;

    private LdapContextFactory ldapContextFactory;

    private LDAPService ldapService;

    @BeforeEach
    public void setup() {
        this.configuration = mock(AppProperties.class);
        when(configuration.getLdapTimeOutMs()).thenReturn(1000);
        AppProperties.LDAPServerConfig serverConfig1 = new AppProperties.LDAPServerConfig();
        serverConfig1.setUrl("ldap://localhost:10389");
        serverConfig1.setDomainName("net02.com.ar");
        when(configuration.getLdapServers()).thenReturn(List.of(serverConfig1));
        this.auditLogService = mock(AuditLogService.class);
        this.ldapContextFactory = mock(LdapContextFactory.class);

        this.ldapService = new LDAPService(this.configuration, this.auditLogService,  this.ldapContextFactory);
    }

    @Test
    public void testAuth() throws ErrorResponse.ExceptionResponse, NamingException {
        InitialLdapContext ldapContextMock = mock(InitialLdapContext.class);
        NamingEnumeration<SearchResult> resultsMock = mock(NamingEnumeration.class);
        when(resultsMock.hasMoreElements()).thenReturn(true, false);
        BasicAttributes attrs = new BasicAttributes();
        String groupTest = "GS.OP.test.Admin";
        attrs.put(new BasicAttribute("memberOf", "CN=" + groupTest));
        String strObjectResult = "cn=usernameTest,ou=PrismaOu,dc=net02,dc=com,dc=ar";
        when(resultsMock.nextElement()).thenReturn(new SearchResult(strObjectResult, strObjectResult, attrs));
        when(ldapContextMock.search(anyString(), anyString(), any(SearchControls.class))).thenReturn(resultsMock);
        when(ldapContextFactory.newInitialLdapContext(ArgumentMatchers.<Hashtable<String, String>>any())).thenReturn(ldapContextMock);

        String usernameTest = "usernameTest";
        LDAPService.LDAPResponse actualResponse = this.ldapService.auth(usernameTest, "userPass", null, ETypeProfile.TYPE1);

        Assertions.assertNotNull(actualResponse);
        Assertions.assertEquals(1, actualResponse.getValid_connections());
        Assertions.assertNotNull(actualResponse.getValidConnection());
        Assertions.assertEquals("net02.com.ar", actualResponse.getValidConnection().getDomainName());
        Assertions.assertTrue(actualResponse.getValidConnection().isAutenticated());
        Assertions.assertEquals(usernameTest, actualResponse.getValidConnection().getUser().getUsername());
        Assertions.assertEquals(1, actualResponse.getValidConnection().getUser().getGroups().size());
        Assertions.assertEquals(groupTest, actualResponse.getValidConnection().getUser().getGroups().get(0));
        Assertions.assertEquals(0, actualResponse.getErrors().size());
        verify(ldapContextFactory, times(1)).newInitialLdapContext(ArgumentMatchers.<Hashtable<String, String>>any());
        verify(ldapContextMock, times(1)).search(anyString(), anyString(), any(SearchControls.class));
        verify(resultsMock, times(1)).nextElement();
        verify(resultsMock, times(2)).hasMoreElements();
    }

    @Test
    public void testAuth_NotDomain() throws NamingException {
        InitialLdapContext ldapContextMock = mock(InitialLdapContext.class);
        NamingEnumeration<SearchResult> resultsMock = mock(NamingEnumeration.class);
        when(resultsMock.hasMoreElements()).thenReturn(true, false);
        BasicAttributes attrs = new BasicAttributes();
        String groupTest = "GS.OP.test.Admin";
        attrs.put(new BasicAttribute("memberOf", "CN=" + groupTest));
        String strObjectResult = "cn=usernameTest,ou=PrismaOu,dc=net02,dc=com,dc=ar";
        when(resultsMock.nextElement()).thenReturn(new SearchResult(strObjectResult, strObjectResult, attrs));
        when(ldapContextMock.search(anyString(), anyString(), any(SearchControls.class))).thenReturn(resultsMock);
        when(ldapContextFactory.newInitialLdapContext(ArgumentMatchers.<Hashtable<String, String>>any())).thenReturn(ldapContextMock);

        String usernameTest = "usernameTest";
        String domainTest = "net01.intra";
        ErrorResponse.ExceptionResponse actualResponse = Assertions.assertThrows(ErrorResponse.ExceptionResponse.class,
                () -> this.ldapService.auth(usernameTest, "userPass", List.of(domainTest), ETypeProfile.TYPE1));

        Assertions.assertEquals(ErrorResponse.ETypeError.BAD_REQUEST, actualResponse.getError());
        Assertions.assertEquals("Domains not founds.", actualResponse.takeMessage().get(0).getMessage());
        verify(ldapContextFactory, times(0)).newInitialLdapContext(ArgumentMatchers.<Hashtable<String, String>>any());
        verify(ldapContextMock, times(0)).search(anyString(), anyString(), any(SearchControls.class));
        verify(resultsMock, times(0)).nextElement();
        verify(resultsMock, times(0)).hasMoreElements();
    }

    @Test
    public void testLdapResponse() {
        String usernameTest = "usernameTest";
        UserInformation user1 = new UserInformation(List.of("GS.OP.test.Login"), usernameTest);
        LDAPService.LDAPConnection ldapConnection1 = new LDAPService.LDAPConnection(user1, true, null, "net02.com.ar");
        ErrorResponse.ExceptionResponse exceptionResponse1 = new ErrorResponse.ExceptionResponse(ErrorResponse.ETypeError.BAD_REQUEST, "Error test message");
        LDAPService.LDAPConnection ldapConnection2 = new LDAPService.LDAPConnection(user1, false, exceptionResponse1, "net01.intra");
        LDAPService.LDAPResponse ldapResponseTest = new LDAPService.LDAPResponse(List.of(ldapConnection1, ldapConnection2));

        List<ErrorResponse.ErrorMessage> errorsList = ldapResponseTest.getErrorsList();
        Assertions.assertNotNull(errorsList);
        Assertions.assertEquals(1, errorsList.size());
        Assertions.assertEquals(ErrorResponse.ETypeError.BAD_REQUEST, errorsList.get(0).getType());
        Assertions.assertEquals("Error test message", errorsList.get(0).getMessage());
    }

    @Test
    public void testCreateUser() throws NamingException, ErrorResponse.ExceptionResponse {
        AdmConnConf.RequestUser requestUser = new AdmConnConf.RequestUser();
        String usernameTest = "usernameTest";
        requestUser.setUsername(usernameTest);
        requestUser.setApplicationCode("APP_CODE_TEST");
        AdmConnConf config = new AdmConnConf();
        String hostTest = "172.16.1.72";
        config.setHost(hostTest);
        config.setRequestUser(requestUser);
        LDAPS ldapMock = mock(LDAPS.class);
        when(ldapContextFactory.createConnection(argThat(admConnConf -> {
            Assertions.assertEquals(hostTest, admConnConf.getHost());
            Assertions.assertEquals(requestUser, admConnConf.getRequestUser());
            return true;
        }))).thenReturn(ldapMock);
        String ouBaseTest = "OU=PrismaOu";
        LdapUser ldapUser = new LdapUser(usernameTest, "net02.com.ar", ouBaseTest, "passwordTest", "test@test.com", "30111222");
        String ouDomain = ouBaseTest + ",DC=net02,DC=com,DC=ar";
        doNothing().when(ldapMock).addUser(argThat(user -> {
            Assertions.assertEquals(usernameTest, user.getSamAccountName());
            return true;
        }), eq(ouDomain));
        doNothing().when(ldapMock).close();
        doNothing().when(auditLogService).logAudit(anyString(), anyString(), any(AdmConnConf.RequestUser.class));

        this.ldapService.createUser(config, ldapUser);

        verify(ldapContextFactory, times(1)).createConnection(argThat(admConnConf -> {
            Assertions.assertEquals(hostTest, admConnConf.getHost());
            Assertions.assertEquals(requestUser, admConnConf.getRequestUser());
            return true;
        }));
        verify(ldapMock, times(1)).addUser(argThat(user -> {
            Assertions.assertEquals(usernameTest, user.getSamAccountName());
            return true;
        }), eq(ouDomain));
        verify(ldapMock, times(1)).close();
        verify(auditLogService, times(1)).logAudit("CREATE", "Crear usuario: " + usernameTest, requestUser);
    }

    @Test
    public void testAddToGrup() throws NamingException {
        AdmConnConf.RequestUser requestUser = new AdmConnConf.RequestUser();
        String usernameTest = "usernameTest";
        requestUser.setUsername(usernameTest);
        requestUser.setApplicationCode("APP_CODE_TEST");
        AdmConnConf config = new AdmConnConf();
        String hostTest = "172.16.1.72";
        config.setHost(hostTest);
        config.setRequestUser(requestUser);
        LDAPS ldapMock = mock(LDAPS.class);
        when(ldapContextFactory.createConnection(argThat(admConnConf -> {
            Assertions.assertEquals(hostTest, admConnConf.getHost());
            Assertions.assertEquals(requestUser, admConnConf.getRequestUser());
            return true;
        }))).thenReturn(ldapMock);
        String ouBaseTest = "OU=PrismaOu";
        String groupDNTest = "GroupDNTest";
        String userDNTest = "userDNTest";
        doNothing().when(ldapMock).modificationGroup(groupDNTest, userDNTest, DirContext.ADD_ATTRIBUTE);
        doNothing().when(ldapMock).close();
        doNothing().when(auditLogService).logAudit(anyString(), anyString(), any(AdmConnConf.RequestUser.class));

        this.ldapService.addToGrup(config, groupDNTest, userDNTest);

        verify(ldapContextFactory, times(1)).createConnection(argThat(admConnConf -> {
            Assertions.assertEquals(hostTest, admConnConf.getHost());
            Assertions.assertEquals(requestUser, admConnConf.getRequestUser());
            return true;
        }));
        verify(ldapMock, times(1)).modificationGroup(groupDNTest, userDNTest, DirContext.ADD_ATTRIBUTE);
        verify(ldapMock, times(1)).close();
        verify(auditLogService, times(1)).logAudit("MODIFY", "Agregar al grupo " + groupDNTest + " el usuario: " + userDNTest, requestUser);
    }

    @Test
    public void testRemoveToGrup() throws NamingException {
        AdmConnConf.RequestUser requestUser = new AdmConnConf.RequestUser();
        String usernameTest = "usernameTest";
        requestUser.setUsername(usernameTest);
        requestUser.setApplicationCode("APP_CODE_TEST");
        AdmConnConf config = new AdmConnConf();
        String hostTest = "172.16.1.72";
        config.setHost(hostTest);
        config.setRequestUser(requestUser);
        LDAPS ldapMock = mock(LDAPS.class);
        when(ldapContextFactory.createConnection(argThat(admConnConf -> {
            Assertions.assertEquals(hostTest, admConnConf.getHost());
            Assertions.assertEquals(requestUser, admConnConf.getRequestUser());
            return true;
        }))).thenReturn(ldapMock);
        String ouBaseTest = "OU=PrismaOu";
        String groupDNTest = "GroupDNTest";
        String userDNTest = "userDNTest";
        doNothing().when(ldapMock).modificationGroup(groupDNTest, userDNTest, DirContext.REMOVE_ATTRIBUTE);
        doNothing().when(ldapMock).close();
        doNothing().when(auditLogService).logAudit(anyString(), anyString(), any(AdmConnConf.RequestUser.class));

        this.ldapService.removeToGrup(config, groupDNTest, userDNTest);

        verify(ldapContextFactory, times(1)).createConnection(argThat(admConnConf -> {
            Assertions.assertEquals(hostTest, admConnConf.getHost());
            Assertions.assertEquals(requestUser, admConnConf.getRequestUser());
            return true;
        }));
        verify(ldapMock, times(1)).modificationGroup(groupDNTest, userDNTest, DirContext.REMOVE_ATTRIBUTE);
        verify(ldapMock, times(1)).close();
        verify(auditLogService, times(1)).logAudit("MODIFY", "Remover del grupo " + groupDNTest + " el usuario: " + userDNTest, requestUser);
    }

    @Test
    public void testUpdatePassword() throws NamingException, ErrorResponse.ExceptionResponse {
        AdmConnConf.RequestUser requestUser = new AdmConnConf.RequestUser();
        String usernameTest = "usernameTest";
        requestUser.setUsername(usernameTest);
        requestUser.setApplicationCode("APP_CODE_TEST");
        AdmConnConf config = new AdmConnConf();
        String hostTest = "172.16.1.72";
        config.setHost(hostTest);
        config.setRequestUser(requestUser);
        LDAPS ldapMock = mock(LDAPS.class);
        when(ldapContextFactory.createConnection(argThat(admConnConf -> {
            Assertions.assertEquals(hostTest, admConnConf.getHost());
            Assertions.assertEquals(requestUser, admConnConf.getRequestUser());
            return true;
        }))).thenReturn(ldapMock);
        String ouBaseTest = "OU=PrismaOu";
        String passwordTest = "passwordTest";
        doNothing().when(ldapMock).updatePassword(usernameTest, passwordTest, ouBaseTest);
        doNothing().when(ldapMock).close();
        doNothing().when(auditLogService).logAudit(anyString(), anyString(), any(AdmConnConf.RequestUser.class));

        this.ldapService.updatePassword(config, usernameTest, passwordTest, ouBaseTest);

        verify(ldapContextFactory, times(1)).createConnection(argThat(admConnConf -> {
            Assertions.assertEquals(hostTest, admConnConf.getHost());
            Assertions.assertEquals(requestUser, admConnConf.getRequestUser());
            return true;
        }));
        verify(ldapMock, times(1)).updatePassword(usernameTest, passwordTest, ouBaseTest);
        verify(ldapMock, times(1)).close();
        verify(auditLogService, times(1)).logAudit("MODIFY", "Actualizar password: " + usernameTest, requestUser);
    }

    @Test
    public void testGetGroups() throws NamingException {
        AdmConnConf.RequestUser requestUser = new AdmConnConf.RequestUser();
        String usernameTest = "usernameTest";
        requestUser.setUsername(usernameTest);
        requestUser.setApplicationCode("APP_CODE_TEST");
        AdmConnConf config = new AdmConnConf();
        String hostTest = "172.16.1.72";
        config.setHost(hostTest);
        config.setRequestUser(requestUser);
        LDAPS ldapMock = mock(LDAPS.class);
        when(ldapContextFactory.createConnection(argThat(admConnConf -> {
            Assertions.assertEquals(hostTest, admConnConf.getHost());
            Assertions.assertEquals(requestUser, admConnConf.getRequestUser());
            return true;
        }))).thenReturn(ldapMock);
        int levelSearchTest = 1;
        String groupName = "GS.test.Nombre";
        Group group1 = new Group(groupName, null, null, null);
        String groupOuTest = "OU=GroupOuTest";
        when(ldapMock.getGroups(groupOuTest, levelSearchTest, groupName, false)).thenReturn(List.of(group1));
        doNothing().when(ldapMock).close();
        doNothing().when(auditLogService).logAudit(anyString(), anyString(), any(AdmConnConf.RequestUser.class));

        List<Group> actualGroups = this.ldapService.getGroups(config, groupOuTest, levelSearchTest, groupName, null);

        Assertions.assertEquals(1, actualGroups.size());
        Assertions.assertEquals(group1, actualGroups.get(0));
        verify(ldapContextFactory, times(1)).createConnection(argThat(admConnConf -> {
            Assertions.assertEquals(hostTest, admConnConf.getHost());
            Assertions.assertEquals(requestUser, admConnConf.getRequestUser());
            return true;
        }));
        verify(ldapMock, times(1)).getGroups(groupOuTest, levelSearchTest, groupName, false);
        verify(ldapMock, times(1)).close();
        verify(auditLogService, times(1)).logAudit("INFO", "Obtener grupos", requestUser);
    }

    @Test
    public void testGetGroups_users() throws NamingException {
        AdmConnConf.RequestUser requestUser = new AdmConnConf.RequestUser();
        String usernameTest = "usernameTest";
        requestUser.setUsername(usernameTest);
        requestUser.setApplicationCode("APP_CODE_TEST");
        AdmConnConf config = new AdmConnConf();
        String hostTest = "172.16.1.72";
        config.setHost(hostTest);
        config.setRequestUser(requestUser);
        LDAPS ldapMock = mock(LDAPS.class);
        when(ldapContextFactory.createConnection(argThat(admConnConf -> {
            Assertions.assertEquals(hostTest, admConnConf.getHost());
            Assertions.assertEquals(requestUser, admConnConf.getRequestUser());
            return true;
        }))).thenReturn(ldapMock);
        int levelSearchTest = 1;
        Boolean withUsers = Boolean.TRUE;
        String groupName = "GS.test.Nombre";
        Group group1 = new Group(groupName, null, null, null);
        String groupOuTest = "OU=GroupOuTest";
        when(ldapMock.getGroups(groupOuTest, levelSearchTest, groupName, true)).thenReturn(List.of(group1));
        doNothing().when(ldapMock).close();
        doNothing().when(auditLogService).logAudit(anyString(), anyString(), any(AdmConnConf.RequestUser.class));

        List<Group> actualGroups = this.ldapService.getGroups(config, groupOuTest, levelSearchTest, groupName, withUsers);

        Assertions.assertEquals(1, actualGroups.size());
        Assertions.assertEquals(group1, actualGroups.get(0));
        verify(ldapContextFactory, times(1)).createConnection(argThat(admConnConf -> {
            Assertions.assertEquals(hostTest, admConnConf.getHost());
            Assertions.assertEquals(requestUser, admConnConf.getRequestUser());
            return true;
        }));
        verify(ldapMock, times(1)).getGroups(groupOuTest, levelSearchTest, groupName, true);
        verify(ldapMock, times(1)).close();
        verify(auditLogService, times(1)).logAudit("INFO", "Obtener grupos", requestUser);
    }

    @Test
    public void testEnableDisableUser() throws NamingException {
        AdmConnConf.RequestUser requestUser = new AdmConnConf.RequestUser();
        String usernameTest = "usernameTest";
        requestUser.setUsername(usernameTest);
        requestUser.setApplicationCode("APP_CODE_TEST");
        AdmConnConf config = new AdmConnConf();
        String hostTest = "172.16.1.72";
        config.setHost(hostTest);
        config.setRequestUser(requestUser);
        LDAPS ldapMock = mock(LDAPS.class);
        when(ldapContextFactory.createConnection(argThat(admConnConf -> {
            Assertions.assertEquals(hostTest, admConnConf.getHost());
            Assertions.assertEquals(requestUser, admConnConf.getRequestUser());
            return true;
        }))).thenReturn(ldapMock);
        boolean enable = true;
        String groupOuTest = "OU=GroupOuTest";
        doNothing().when(ldapMock).enableDisableUser(usernameTest, groupOuTest, enable);
        doNothing().when(ldapMock).close();
        doNothing().when(auditLogService).logAudit(anyString(), anyString(), any(AdmConnConf.RequestUser.class));

        this.ldapService.enableDisableUser(config, usernameTest, groupOuTest, enable);

        verify(ldapContextFactory, times(1)).createConnection(argThat(admConnConf -> {
            Assertions.assertEquals(hostTest, admConnConf.getHost());
            Assertions.assertEquals(requestUser, admConnConf.getRequestUser());
            return true;
        }));
        verify(ldapMock, times(1)).enableDisableUser(usernameTest, groupOuTest, enable);
        verify(ldapMock, times(1)).close();
        verify(auditLogService, times(1)).logAudit("MODIFY", "Habilitar o deshabilitar usuario: " + usernameTest, requestUser);
    }

    @Test
    public void testGetUsers() throws NamingException {
        AdmConnConf.RequestUser requestUser = new AdmConnConf.RequestUser();
        String usernameTest = "usernameTest";
        requestUser.setUsername(usernameTest);
        requestUser.setApplicationCode("APP_CODE_TEST");
        AdmConnConf config = new AdmConnConf();
        String hostTest = "172.16.1.72";
        config.setHost(hostTest);
        config.setRequestUser(requestUser);
        String configConnectionUsername = "configConnectionUsername";
        config.setUserName(configConnectionUsername);
        LDAPS ldapMock = mock(LDAPS.class);
        when(ldapContextFactory.createConnection(argThat(admConnConf -> {
            Assertions.assertEquals(hostTest, admConnConf.getHost());
            Assertions.assertEquals(requestUser, admConnConf.getRequestUser());
            return true;
        }))).thenReturn(ldapMock);
        String ouBaseTest = "OU=PrismaOu";
        LdapUser ldapUser1 = new LdapUser(usernameTest, "net02.com.ar", ouBaseTest, "passwordTest", "test@test.com", "30111222");
        LdapUser ldapUser2 = new LdapUser(configConnectionUsername, "net02.com.ar", ouBaseTest, "passwordTest2", "test2@test.com", "30111333");
        when(ldapMock.getUsers(ouBaseTest, usernameTest)).thenReturn(List.of(ldapUser1, ldapUser2));
        doNothing().when(ldapMock).close();
        doNothing().when(auditLogService).logAudit(anyString(), anyString(), any(AdmConnConf.RequestUser.class));

        List<LdapUser> actualUsers = this.ldapService.getUsers(config, ouBaseTest, usernameTest);

        Assertions.assertEquals(1, actualUsers.size());
        Assertions.assertEquals(ldapUser1, actualUsers.get(0));
        verify(ldapContextFactory, times(1)).createConnection(argThat(admConnConf -> {
            Assertions.assertEquals(hostTest, admConnConf.getHost());
            Assertions.assertEquals(requestUser, admConnConf.getRequestUser());
            return true;
        }));
        verify(ldapMock, times(1)).getUsers(ouBaseTest, usernameTest);
        verify(ldapMock, times(1)).close();
        verify(auditLogService, times(1)).logAudit("INFO", "Obtener usuario " + usernameTest, requestUser);
    }

    @Test
    public void testGetUser() throws NamingException {
        AdmConnConf.RequestUser requestUser = new AdmConnConf.RequestUser();
        String usernameTest = "usernameTest";
        requestUser.setUsername(usernameTest);
        requestUser.setApplicationCode("APP_CODE_TEST");
        AdmConnConf config = new AdmConnConf();
        String hostTest = "172.16.1.72";
        config.setHost(hostTest);
        config.setRequestUser(requestUser);
        String configConnectionUsername = "configConnectionUsername";
        config.setUserName(configConnectionUsername);
        LDAPS ldapMock = mock(LDAPS.class);
        when(ldapContextFactory.createConnection(argThat(admConnConf -> {
            Assertions.assertEquals(hostTest, admConnConf.getHost());
            Assertions.assertEquals(requestUser, admConnConf.getRequestUser());
            return true;
        }))).thenReturn(ldapMock);
        String ouBaseTest = "OU=PrismaOu";
        LdapUser ldapUser1 = new LdapUser(usernameTest, "net02.com.ar", ouBaseTest, "passwordTest", "test@test.com", "30111222");
        String samAccountNameTest = "samAccountNameTest";
        when(ldapMock.getUser(ouBaseTest, samAccountNameTest)).thenReturn(ldapUser1);
        doNothing().when(ldapMock).close();
        doNothing().when(auditLogService).logAudit(anyString(), anyString(), any(AdmConnConf.RequestUser.class));

        LdapUser actualUser = this.ldapService.getUser(config, ouBaseTest, samAccountNameTest);

        Assertions.assertEquals(ldapUser1, actualUser);
        verify(ldapContextFactory, times(1)).createConnection(argThat(admConnConf -> {
            Assertions.assertEquals(hostTest, admConnConf.getHost());
            Assertions.assertEquals(requestUser, admConnConf.getRequestUser());
            return true;
        }));
        verify(ldapMock, times(1)).getUser(ouBaseTest, samAccountNameTest);
        verify(ldapMock, times(1)).close();
        verify(auditLogService, times(1)).logAudit("INFO", "Obtener usuario por account " + samAccountNameTest, requestUser);
    }

    @Test
    public void testGetUsersList() throws NamingException {
        AdmConnConf.RequestUser requestUser = new AdmConnConf.RequestUser();
        String usernameTest = "usernameTest";
        requestUser.setUsername(usernameTest);
        requestUser.setApplicationCode("APP_CODE_TEST");
        AdmConnConf config = new AdmConnConf();
        String hostTest = "172.16.1.72";
        config.setHost(hostTest);
        config.setRequestUser(requestUser);
        String configConnectionUsername = "configConnectionUsername";
        config.setUserName(configConnectionUsername);
        LDAPS ldapMock = mock(LDAPS.class);
        when(ldapContextFactory.createConnection(argThat(admConnConf -> {
            Assertions.assertEquals(hostTest, admConnConf.getHost());
            Assertions.assertEquals(requestUser, admConnConf.getRequestUser());
            return true;
        }))).thenReturn(ldapMock);
        String distinguishedNameTest1 = "distinguishedNameTest1";
        String distinguishedNameTest2 = "distinguishedNameTest2";
        String ouBaseTest = "OU=PrismaOu";
        LdapUser ldapUser1 = new LdapUser(usernameTest, "net02.com.ar", ouBaseTest, "passwordTest", "test@test.com", "30111222");
        LdapUser ldapUser2 = new LdapUser(usernameTest, "net02.com.ar", ouBaseTest, "passwordTest", "test@test.com", "30111222");
        when(ldapMock.getUsers(List.of(distinguishedNameTest1, distinguishedNameTest2))).thenReturn(List.of(ldapUser1, ldapUser2));
        doNothing().when(ldapMock).close();
        doNothing().when(auditLogService).logAudit(anyString(), anyString(), any(AdmConnConf.RequestUser.class));

        List<LdapUser> actualUsers = this.ldapService.getUsers(config, List.of(distinguishedNameTest1, distinguishedNameTest2));

        Assertions.assertEquals(2, actualUsers.size());
        Assertions.assertEquals(ldapUser1, actualUsers.get(0));
        Assertions.assertEquals(ldapUser2, actualUsers.get(1));
        verify(ldapContextFactory, times(1)).createConnection(argThat(admConnConf -> {
            Assertions.assertEquals(hostTest, admConnConf.getHost());
            Assertions.assertEquals(requestUser, admConnConf.getRequestUser());
            return true;
        }));
        verify(ldapMock, times(1)).getUsers(List.of(distinguishedNameTest1, distinguishedNameTest2));
        verify(ldapMock, times(1)).close();
        verify(auditLogService, times(1)).logAudit("INFO", "Obtener usuario por " + List.of(distinguishedNameTest1, distinguishedNameTest2), requestUser);
    }

    @Test
    public void testGetOus() throws NamingException {
        AdmConnConf.RequestUser requestUser = new AdmConnConf.RequestUser();
        String usernameTest = "usernameTest";
        requestUser.setUsername(usernameTest);
        requestUser.setApplicationCode("APP_CODE_TEST");
        AdmConnConf config = new AdmConnConf();
        String hostTest = "172.16.1.72";
        config.setHost(hostTest);
        config.setRequestUser(requestUser);
        String configConnectionUsername = "configConnectionUsername";
        config.setUserName(configConnectionUsername);
        LDAPS ldapMock = mock(LDAPS.class);
        when(ldapContextFactory.createConnection(argThat(admConnConf -> {
            Assertions.assertEquals(hostTest, admConnConf.getHost());
            Assertions.assertEquals(requestUser, admConnConf.getRequestUser());
            return true;
        }))).thenReturn(ldapMock);
        String ouBaseTest = "OU=PrismaOu";
        BasicAttributes attrs = new BasicAttributes();
        attrs.put(new BasicAttribute("name", ouBaseTest));
        String distinguishedNameOu = ouBaseTest + "CN=net02,CN=com,CN=ar";
        attrs.put(new BasicAttribute("distinguishedName", distinguishedNameOu));
        Ou ou1 = new Ou(attrs, null);
        when(ldapMock.getOus(ouBaseTest, true)).thenReturn(List.of(ou1));
        doNothing().when(ldapMock).close();
        doNothing().when(auditLogService).logAudit(anyString(), anyString(), any(AdmConnConf.RequestUser.class));

        List<Ou> actualOus = this.ldapService.getOus(config, ouBaseTest, true);

        Assertions.assertEquals(1, actualOus.size());
        Assertions.assertEquals(ou1, actualOus.get(0));
        verify(ldapContextFactory, times(1)).createConnection(argThat(admConnConf -> {
            Assertions.assertEquals(hostTest, admConnConf.getHost());
            Assertions.assertEquals(requestUser, admConnConf.getRequestUser());
            return true;
        }));
        verify(ldapMock, times(1)).getOus(ouBaseTest, true);
        verify(ldapMock, times(1)).close();
        verify(auditLogService, times(0)).logAudit(anyString(), anyString(), any(AdmConnConf.RequestUser.class));
    }

    @Test
    public void testGetOus_UsersNull() throws NamingException {
        AdmConnConf.RequestUser requestUser = new AdmConnConf.RequestUser();
        String usernameTest = "usernameTest";
        requestUser.setUsername(usernameTest);
        requestUser.setApplicationCode("APP_CODE_TEST");
        AdmConnConf config = new AdmConnConf();
        String hostTest = "172.16.1.72";
        config.setHost(hostTest);
        config.setRequestUser(requestUser);
        String configConnectionUsername = "configConnectionUsername";
        config.setUserName(configConnectionUsername);
        LDAPS ldapMock = mock(LDAPS.class);
        when(ldapContextFactory.createConnection(argThat(admConnConf -> {
            Assertions.assertEquals(hostTest, admConnConf.getHost());
            Assertions.assertEquals(requestUser, admConnConf.getRequestUser());
            return true;
        }))).thenReturn(ldapMock);
        String ouBaseTest = "OU=PrismaOu";
        BasicAttributes attrs = new BasicAttributes();
        attrs.put(new BasicAttribute("name", ouBaseTest));
        String distinguishedNameOu = ouBaseTest + "CN=net02,CN=com,CN=ar";
        attrs.put(new BasicAttribute("distinguishedName", distinguishedNameOu));
        Ou ou1 = new Ou(attrs, null);
        when(ldapMock.getOus(ouBaseTest, false)).thenReturn(List.of(ou1));
        doNothing().when(ldapMock).close();
        doNothing().when(auditLogService).logAudit(anyString(), anyString(), any(AdmConnConf.RequestUser.class));

        List<Ou> actualOus = this.ldapService.getOus(config, ouBaseTest, null);

        Assertions.assertEquals(1, actualOus.size());
        Assertions.assertEquals(ou1, actualOus.get(0));
        verify(ldapContextFactory, times(1)).createConnection(argThat(admConnConf -> {
            Assertions.assertEquals(hostTest, admConnConf.getHost());
            Assertions.assertEquals(requestUser, admConnConf.getRequestUser());
            return true;
        }));
        verify(ldapMock, times(1)).getOus(ouBaseTest, false);
        verify(ldapMock, times(1)).close();
        verify(auditLogService, times(0)).logAudit(anyString(), anyString(), any(AdmConnConf.RequestUser.class));
    }

    @Test
    public void testGetUsersByGroup() throws NamingException {
        AdmConnConf.RequestUser requestUser = new AdmConnConf.RequestUser();
        String usernameTest = "usernameTest";
        requestUser.setUsername(usernameTest);
        requestUser.setApplicationCode("APP_CODE_TEST");
        AdmConnConf config = new AdmConnConf();
        String hostTest = "172.16.1.72";
        config.setHost(hostTest);
        config.setRequestUser(requestUser);
        String configConnectionUsername = "configConnectionUsername";
        config.setUserName(configConnectionUsername);
        LDAPS ldapMock = mock(LDAPS.class);
        when(ldapContextFactory.createConnection(argThat(admConnConf -> {
            Assertions.assertEquals(hostTest, admConnConf.getHost());
            Assertions.assertEquals(requestUser, admConnConf.getRequestUser());
            return true;
        }))).thenReturn(ldapMock);
        String securityGroupTest = "GS.test.Prisma";
        String ouBaseTest = "OU=PrismaOu";
        Integer levelSearch = 1;
        LdapUser ldapUser1 = new LdapUser(usernameTest, "net02.com.ar", ouBaseTest, "passwordTest", "test@test.com", "30111222");
        when(ldapMock.findUsersByGroup(securityGroupTest, ouBaseTest, levelSearch)).thenReturn(List.of(ldapUser1));
        doNothing().when(ldapMock).close();
        doNothing().when(auditLogService).logAudit(anyString(), anyString(), any(AdmConnConf.RequestUser.class));

        List<LdapUser> actualUsers = this.ldapService.getUsersByGroup(config, securityGroupTest, ouBaseTest, levelSearch);

        Assertions.assertEquals(1, actualUsers.size());
        Assertions.assertEquals(ldapUser1, actualUsers.get(0));
        verify(ldapContextFactory, times(1)).createConnection(argThat(admConnConf -> {
            Assertions.assertEquals(hostTest, admConnConf.getHost());
            Assertions.assertEquals(requestUser, admConnConf.getRequestUser());
            return true;
        }));
        verify(ldapMock, times(1)).findUsersByGroup(securityGroupTest, ouBaseTest, levelSearch);
        verify(ldapMock, times(1)).close();
        verify(auditLogService, times(1)).logAudit("INFO", "Obtener usuarios por grupo " + securityGroupTest, requestUser);
    }

    @Test
    public void testUnlockUser() throws NamingException {
        AdmConnConf.RequestUser requestUser = new AdmConnConf.RequestUser();
        String usernameTest = "usernameTest";
        requestUser.setUsername(usernameTest);
        requestUser.setApplicationCode("APP_CODE_TEST");
        AdmConnConf config = new AdmConnConf();
        String hostTest = "172.16.1.72";
        config.setHost(hostTest);
        config.setRequestUser(requestUser);
        LDAPS ldapMock = mock(LDAPS.class);
        when(ldapContextFactory.createConnection(argThat(admConnConf -> {
            Assertions.assertEquals(hostTest, admConnConf.getHost());
            Assertions.assertEquals(requestUser, admConnConf.getRequestUser());
            return true;
        }))).thenReturn(ldapMock);
        String ouTest = "OU=GroupOuTest";
        String samAccountNameTest = "samAccountNameTest";
        doNothing().when(ldapMock).unlockUser(ouTest, samAccountNameTest);
        doNothing().when(ldapMock).close();
        doNothing().when(auditLogService).logAudit(anyString(), anyString(), any(AdmConnConf.RequestUser.class));

        this.ldapService.unlockUser(config, ouTest, samAccountNameTest);

        verify(ldapContextFactory, times(1)).createConnection(argThat(admConnConf -> {
            Assertions.assertEquals(hostTest, admConnConf.getHost());
            Assertions.assertEquals(requestUser, admConnConf.getRequestUser());
            return true;
        }));
        verify(ldapMock, times(1)).unlockUser(ouTest, samAccountNameTest);
        verify(ldapMock, times(1)).close();
        verify(auditLogService, times(1)).logAudit("MODIFY", "Desbloquear usuario: " + samAccountNameTest, requestUser);
    }

    @Test
    public void testUpdateUserAttributes() throws NamingException {
        AdmConnConf.RequestUser requestUser = new AdmConnConf.RequestUser();
        String usernameTest = "usernameTest";
        requestUser.setUsername(usernameTest);
        requestUser.setApplicationCode("APP_CODE_TEST");
        AdmConnConf config = new AdmConnConf();
        String hostTest = "172.16.1.72";
        config.setHost(hostTest);
        config.setRequestUser(requestUser);
        LDAPS ldapMock = mock(LDAPS.class);
        when(ldapContextFactory.createConnection(argThat(admConnConf -> {
            Assertions.assertEquals(hostTest, admConnConf.getHost());
            Assertions.assertEquals(requestUser, admConnConf.getRequestUser());
            return true;
        }))).thenReturn(ldapMock);
        String ouTest = "OU=GroupOuTest";
        String givenName = "Juan";
        String sn = "Perez";
        String mail = "juan.perez@test.com";
        String dni = "30111222";
        doNothing().when(ldapMock).updateUserAttributes(usernameTest, ouTest, givenName, sn, mail, "Juan Perez", dni);
        doNothing().when(ldapMock).close();
        doNothing().when(auditLogService).logAudit(anyString(), anyString(), any(AdmConnConf.RequestUser.class));

        this.ldapService.updateUserAttributes(config, usernameTest, ouTest, givenName, sn, mail, dni);

        verify(ldapContextFactory, times(1)).createConnection(argThat(admConnConf -> {
            Assertions.assertEquals(hostTest, admConnConf.getHost());
            Assertions.assertEquals(requestUser, admConnConf.getRequestUser());
            return true;
        }));
        verify(ldapMock, times(1)).updateUserAttributes(usernameTest, ouTest, givenName, sn, mail, "Juan Perez", dni);
        verify(ldapMock, times(1)).close();
        verify(auditLogService, times(1)).logAudit("MODIFY", "Actualizar atributos usuario: " + usernameTest, requestUser);
    }

}
