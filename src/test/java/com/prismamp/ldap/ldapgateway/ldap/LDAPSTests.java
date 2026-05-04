package com.prismamp.ldap.ldapgateway.ldap;

import com.prismamp.ldap.ldapgateway.ldap.model.Group;
import com.prismamp.ldap.ldapgateway.ldap.model.LdapGroup;
import com.prismamp.ldap.ldapgateway.ldap.model.LdapUser;
import com.prismamp.ldap.ldapgateway.ldap.model.Ou;
import com.prismamp.ldap.ldapgateway.model.ErrorResponse;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentMatchers;

import javax.naming.NamingEnumeration;
import javax.naming.NamingException;
import javax.naming.directory.Attributes;
import javax.naming.directory.BasicAttribute;
import javax.naming.directory.BasicAttributes;
import javax.naming.directory.InitialDirContext;
import javax.naming.directory.ModificationItem;
import javax.naming.directory.SearchControls;
import javax.naming.directory.SearchResult;
import java.util.Hashtable;
import java.util.List;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.anyString;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.times;

public class LDAPSTests {

    private InitialDirContext connection;

    private LDAPS ldaps;

    @BeforeEach
    public void setup() throws NamingException {
        this.connection = mock(InitialDirContext.class);
        LdapContextFactory ldapContextFactory = mock(LdapContextFactory.class);
        when(ldapContextFactory.newInitialDirContext(ArgumentMatchers.<Hashtable<String,String>>any())).thenReturn(connection);
        this.ldaps = new LDAPS(ldapContextFactory, "172.16.0.0",80,true,"usernameTest", "passwordTest", true);
    }

    @Test
    public void testInitializationCase() throws NamingException {
        InitialDirContext connection = mock(InitialDirContext.class);
        LdapContextFactory ldapContextFactory = mock(LdapContextFactory.class);
        when(ldapContextFactory.newInitialDirContext(ArgumentMatchers.<Hashtable<String,String>>any())).thenReturn(connection);
        new LDAPS(ldapContextFactory, "172.16.0.0",80,false,"usernameTest", "passwordTest", false);
    }

    @Test
    public void testModificationGroup() throws NamingException {
        doNothing().when(this.connection).modifyAttributes(anyString(), any(ModificationItem[].class));

        String groupDnTest = "CN=GS.OP.test.Admin,OU=Prisma_test,DC=net02,DC=com,DC=ar";
        String userDnTest = "CN=B00007.admin,OU=B00007_Galicia,OU=Prisma_test,DC=net02,DC=com,DC=ar";
        int actionTest = 1;
        this.ldaps.modificationGroup(groupDnTest, userDnTest, actionTest);

        verify(this.connection,  times(1)).modifyAttributes(anyString(), any(ModificationItem[].class));
    }

    @Test
    public void testModificationGroup_Exception() throws NamingException {
        doThrow(new NamingException("Naming Exception Test message")).when(this.connection).modifyAttributes(anyString(), any(ModificationItem[].class));

        String groupDnTest = "CN=GS.OP.test.Admin,OU=Prisma_test,DC=net02,DC=com,DC=ar";
        String userDnTest = "CN=B00007.admin,OU=B00007_Galicia,OU=Prisma_test,DC=net02,DC=com,DC=ar";
        int actionTest = 1;
        this.ldaps.modificationGroup(groupDnTest, userDnTest, actionTest);

        verify(this.connection,  times(1)).modifyAttributes(anyString(), any(ModificationItem[].class));
    }

    @Test
    public void testAddUser() throws NamingException, ErrorResponse.ExceptionResponse {
        when(this.connection.createSubcontext(anyString(), any(Attributes.class))).thenReturn(null);
        NamingEnumeration<SearchResult> resultsMock = mock(NamingEnumeration.class);
        when(resultsMock.hasMore()).thenReturn(true);
        BasicAttributes attrs = new BasicAttributes();
        String usernameTest = "usernameTest";
        attrs.put(new BasicAttribute("sAMAccountName", usernameTest));
        String strObjectResult = "cn=usernameTest,ou=PrismaOu,dc=net02,dc=com,dc=ar";
        attrs.put(new BasicAttribute("distinguishedName", strObjectResult));
        when(resultsMock.next()).thenReturn(new SearchResult(strObjectResult, strObjectResult, attrs));
        when(this.connection.search(anyString(), anyString(), any(SearchControls.class))).thenReturn(resultsMock);
        doNothing().when(this.connection).modifyAttributes(anyString(), any(ModificationItem[].class));

        String ouBaseTest = "OU=PrismaOu";
        LdapUser ldapUserTest = new LdapUser(usernameTest, "net02.com.ar", ouBaseTest, "passwordTest", "test@test.com", "30111222");
        this.ldaps.addUser(ldapUserTest, ouBaseTest);

        verify(this.connection, times(1)).createSubcontext(anyString(), any(Attributes.class));
        String searchFilter = "(&(objectClass=user)(sAMAccountName=" + usernameTest + "))";
        verify(this.connection, times(1)).search(eq(ouBaseTest), eq(searchFilter), argThat(searchControls -> {
            Assertions.assertEquals(SearchControls.SUBTREE_SCOPE, searchControls.getSearchScope());
            return true;
        }));
        verify(resultsMock, times(1)).hasMore();
        verify(resultsMock, times(1)).next();
        verify(this.connection,  times(1)).modifyAttributes(anyString(), any(ModificationItem[].class));
    }

    @Test
    public void testUpdatePassword() throws NamingException, ErrorResponse.ExceptionResponse {
        NamingEnumeration<SearchResult> resultsMock = mock(NamingEnumeration.class);
        when(resultsMock.hasMore()).thenReturn(true);
        BasicAttributes attrs = new BasicAttributes();
        String usernameTest = "usernameTest";
        attrs.put(new BasicAttribute("sAMAccountName", usernameTest));
        String strObjectResult = "cn=usernameTest,ou=PrismaOu,dc=net02,dc=com,dc=ar";
        attrs.put(new BasicAttribute("distinguishedName", strObjectResult));
        when(resultsMock.next()).thenReturn(new SearchResult(strObjectResult, strObjectResult, attrs));
        when(this.connection.search(anyString(), anyString(), any(SearchControls.class))).thenReturn(resultsMock);
        doNothing().when(this.connection).modifyAttributes(anyString(), any(ModificationItem[].class));

        String ouBaseTest = "OU=PrismaOu";
        String passwordTest = "passwordTest";
        this.ldaps.updatePassword(usernameTest, passwordTest, ouBaseTest);

        String searchFilter = "(&(objectClass=user)(sAMAccountName=" + usernameTest + "))";
        verify(this.connection, times(1)).search(eq(ouBaseTest), eq(searchFilter), argThat(searchControls -> {
            Assertions.assertEquals(SearchControls.SUBTREE_SCOPE, searchControls.getSearchScope());
            return true;
        }));
        verify(resultsMock, times(1)).hasMore();
        verify(resultsMock, times(1)).next();
        verify(this.connection,  times(1)).modifyAttributes(anyString(), any(ModificationItem[].class));
    }

    @Test
    public void testUpdatePassword_NoMore() throws NamingException, ErrorResponse.ExceptionResponse {
        NamingEnumeration<SearchResult> resultsMock = mock(NamingEnumeration.class);
        when(resultsMock.hasMore()).thenReturn(false);
        BasicAttributes attrs = new BasicAttributes();
        String usernameTest = "usernameTest";
        attrs.put(new BasicAttribute("sAMAccountName", usernameTest));
        String strObjectResult = "cn=usernameTest,ou=PrismaOu,dc=net02,dc=com,dc=ar";
        attrs.put(new BasicAttribute("distinguishedName", strObjectResult));
        when(resultsMock.next()).thenReturn(new SearchResult(strObjectResult, strObjectResult, attrs));
        when(this.connection.search(anyString(), anyString(), any(SearchControls.class))).thenReturn(resultsMock);
        doNothing().when(this.connection).modifyAttributes(anyString(), any(ModificationItem[].class));

        String ouBaseTest = "OU=PrismaOu";
        String passwordTest = "passwordTest";
        NamingException actualResponse = Assertions.assertThrows(NamingException.class,
                () -> this.ldaps.updatePassword(usernameTest, passwordTest, ouBaseTest));

        Assertions.assertEquals("User not found", actualResponse.getMessage());
        String searchFilter = "(&(objectClass=user)(sAMAccountName=" + usernameTest + "))";
        verify(this.connection, times(1)).search(eq(ouBaseTest), eq(searchFilter), argThat(searchControls -> {
            Assertions.assertEquals(SearchControls.SUBTREE_SCOPE, searchControls.getSearchScope());
            return true;
        }));
        verify(resultsMock, times(1)).hasMore();
        verify(resultsMock, times(0)).next();
        verify(this.connection,  times(0)).modifyAttributes(anyString(), any(ModificationItem[].class));
    }

    @Test
    public void testUpdatePassword_NoAttr() throws NamingException, ErrorResponse.ExceptionResponse {
        NamingEnumeration<SearchResult> resultsMock = mock(NamingEnumeration.class);
        when(resultsMock.hasMore()).thenReturn(true, false);
        BasicAttributes attrs = new BasicAttributes();
        String usernameTest = "usernameTest";
        attrs.put(new BasicAttribute("sAMAccountName", "otherUsernameTest"));
        String strObjectResult = "cn=usernameTest,ou=PrismaOu,dc=net02,dc=com,dc=ar";
        attrs.put(new BasicAttribute("distinguishedName", strObjectResult));
        when(resultsMock.next()).thenReturn(new SearchResult(strObjectResult, strObjectResult, attrs));
        when(this.connection.search(anyString(), anyString(), any(SearchControls.class))).thenReturn(resultsMock);
        doNothing().when(this.connection).modifyAttributes(anyString(), any(ModificationItem[].class));

        String ouBaseTest = "OU=PrismaOu";
        String passwordTest = "passwordTest";
        NamingException actualResponse = Assertions.assertThrows(NamingException.class,
                () -> this.ldaps.updatePassword(usernameTest, passwordTest, ouBaseTest));

        Assertions.assertEquals("User not found", actualResponse.getMessage());
        String searchFilter = "(&(objectClass=user)(sAMAccountName=" + usernameTest + "))";
        verify(this.connection, times(1)).search(eq(ouBaseTest), eq(searchFilter), argThat(searchControls -> {
            Assertions.assertEquals(SearchControls.SUBTREE_SCOPE, searchControls.getSearchScope());
            return true;
        }));
        verify(resultsMock, times(2)).hasMore();
        verify(resultsMock, times(1)).next();
        verify(this.connection,  times(0)).modifyAttributes(anyString(), any(ModificationItem[].class));
    }

    @Test
    public void testGetGroups() throws NamingException {
        NamingEnumeration<SearchResult> resultsMock = mock(NamingEnumeration.class);
        when(resultsMock.hasMore()).thenReturn(true, false);
        BasicAttributes attrs = new BasicAttributes();
        String groupName = "GS.OP.test.Login";
        attrs.put(new BasicAttribute("sAMAccountName", groupName));
        String strObjectResult = "cn=GS.OP.test.Login,ou=PrismaOu,dc=net02,dc=com,dc=ar";
        attrs.put(new BasicAttribute("distinguishedName", strObjectResult));
        when(resultsMock.next()).thenReturn(new SearchResult(strObjectResult, strObjectResult, attrs));
        when(this.connection.search(anyString(), anyString(), any(SearchControls.class))).thenReturn(resultsMock);

        String ouBaseTest = "OU=PrismaOu";
        int subtreeScope = SearchControls.SUBTREE_SCOPE;
        List<Group> actualResponse = this.ldaps.getGroups(ouBaseTest, subtreeScope, groupName, false);

        Assertions.assertEquals(1, actualResponse.size());
        Assertions.assertEquals(groupName, actualResponse.get(0).getSAMAccountName());
        Assertions.assertEquals(0, actualResponse.get(0).getMembers().size());
        Assertions.assertNull(actualResponse.get(0).getMemberUsers());
        String searchFilter = "(&(objectClass=group)(cn=" + groupName + "))";
        verify(this.connection, times(1)).search(eq(ouBaseTest), eq(searchFilter), argThat(searchControls -> {
            Assertions.assertEquals(subtreeScope, searchControls.getSearchScope());
            return true;
        }));
        verify(resultsMock, times(2)).hasMore();
        verify(resultsMock, times(1)).next();
    }

    @Test
    public void testGetGroups_WithUser() throws NamingException {
        NamingEnumeration<SearchResult> resultsMock = mock(NamingEnumeration.class);
        when(resultsMock.hasMore()).thenReturn(true, false);
        BasicAttributes attrs = new BasicAttributes();
        String groupName = "GS.OP.test.Login";
        attrs.put(new BasicAttribute("sAMAccountName", groupName));
        String strObjectResult = "cn=GS.OP.test.Login,ou=PrismaOu,dc=net02,dc=com,dc=ar";
        attrs.put(new BasicAttribute("distinguishedName", strObjectResult));
        String usernameTest = "usernameTest";
        String dcBaseTest = "OU=PrismaOu,DC=net02,DC=com,DC=ar";
        String distinguishedNameUser = "CN=" + usernameTest + "," + dcBaseTest;
        attrs.put(new BasicAttribute("member", distinguishedNameUser));
        when(resultsMock.next()).thenReturn(new SearchResult(strObjectResult, strObjectResult, attrs));
        String ouBaseTest = "OU=PrismaOu";
        String searchFilter = "(&(objectClass=group)(cn=" + groupName + "))";
        int subtreeScope = SearchControls.SUBTREE_SCOPE;
        when(this.connection.search(eq(ouBaseTest), eq(searchFilter), argThat(searchControls -> {
            Assertions.assertEquals(subtreeScope, searchControls.getSearchScope());
            return true;
        }))).thenReturn(resultsMock);
        NamingEnumeration<SearchResult> resultsUsersMock = mock(NamingEnumeration.class);
        when(resultsUsersMock.hasMore()).thenReturn(true, false);
        BasicAttributes userAttrs = new BasicAttributes();
        userAttrs.put(new BasicAttribute("distinguishedName", distinguishedNameUser));
        when(resultsUsersMock.next()).thenReturn(new SearchResult(strObjectResult, strObjectResult, userAttrs));
        String searchUsersFilter = "(&(objectClass=user)(distinguishedName=" + distinguishedNameUser + "))";
        when(this.connection.search(eq(dcBaseTest), eq(searchUsersFilter), argThat(searchControls -> {
            Assertions.assertEquals(subtreeScope, searchControls.getSearchScope());
            return true;
        }))).thenReturn(resultsUsersMock);

        List<Group> actualResponse = this.ldaps.getGroups(ouBaseTest, subtreeScope, groupName, true);

        Assertions.assertEquals(1, actualResponse.size());
        Assertions.assertEquals(groupName, actualResponse.get(0).getSAMAccountName());
        Assertions.assertEquals(1, actualResponse.get(0).getMembers().size());
        Assertions.assertNotNull(actualResponse.get(0).getMemberUsers());
        Assertions.assertEquals(1, actualResponse.get(0).getMemberUsers().size());
        Assertions.assertEquals(distinguishedNameUser, actualResponse.get(0).getMemberUsers().get(0).getDistinguishedName());
        verify(this.connection, times(1)).search(eq(ouBaseTest), eq(searchFilter), argThat(searchControls -> {
            Assertions.assertEquals(subtreeScope, searchControls.getSearchScope());
            return true;
        }));
        verify(this.connection, times(1)).search(eq(dcBaseTest), eq(searchUsersFilter), argThat(searchControls -> {
            Assertions.assertEquals(subtreeScope, searchControls.getSearchScope());
            return true;
        }));
        verify(resultsMock, times(2)).hasMore();
        verify(resultsMock, times(1)).next();
        verify(resultsUsersMock, times(2)).hasMore();
        verify(resultsUsersMock, times(1)).next();
    }

    @Test
    public void testGetGroups_NotMembers() throws NamingException {
        NamingEnumeration<SearchResult> resultsMock = mock(NamingEnumeration.class);
        when(resultsMock.hasMore()).thenReturn(true, false);
        BasicAttributes attrs = new BasicAttributes();
        String groupName = "GS.OP.test.Login";
        attrs.put(new BasicAttribute("sAMAccountName", groupName));
        String strObjectResult = "cn=GS.OP.test.Login,ou=PrismaOu,dc=net02,dc=com,dc=ar";
        attrs.put(new BasicAttribute("distinguishedName", strObjectResult));
        when(resultsMock.next()).thenReturn(new SearchResult(strObjectResult, strObjectResult, attrs));
        String ouBaseTest = "OU=PrismaOu";
        String searchFilter = "(&(objectClass=group))";
        int subtreeScope = SearchControls.SUBTREE_SCOPE;
        when(this.connection.search(eq(ouBaseTest), eq(searchFilter), argThat(searchControls -> {
            Assertions.assertEquals(subtreeScope, searchControls.getSearchScope());
            return true;
        }))).thenReturn(resultsMock);

        List<Group> actualResponse = this.ldaps.getGroups(ouBaseTest, subtreeScope, null, true);

        Assertions.assertEquals(1, actualResponse.size());
        Assertions.assertEquals(groupName, actualResponse.get(0).getSAMAccountName());
        Assertions.assertEquals(0, actualResponse.get(0).getMembers().size());
        Assertions.assertNull(actualResponse.get(0).getMemberUsers());
        verify(this.connection, times(1)).search(eq(ouBaseTest), eq(searchFilter), argThat(searchControls -> {
            Assertions.assertEquals(subtreeScope, searchControls.getSearchScope());
            return true;
        }));
        verify(resultsMock, times(2)).hasMore();
        verify(resultsMock, times(1)).next();
    }

    @Test
    public void testEnableDisableUser() throws NamingException {
        NamingEnumeration<SearchResult> resultsMock = mock(NamingEnumeration.class);
        when(resultsMock.hasMore()).thenReturn(true);
        BasicAttributes attrs = new BasicAttributes();
        String usernameTest = "usernameTest";
        attrs.put(new BasicAttribute("sAMAccountName", usernameTest));
        String strObjectResult = "cn=usernameTest,ou=PrismaOu,dc=net02,dc=com,dc=ar";
        attrs.put(new BasicAttribute("distinguishedName", strObjectResult));
        when(resultsMock.next()).thenReturn(new SearchResult(strObjectResult, strObjectResult, attrs));
        when(this.connection.search(anyString(), anyString(), any(SearchControls.class))).thenReturn(resultsMock);
        doNothing().when(this.connection).modifyAttributes(anyString(), any(ModificationItem[].class));

        String ouBaseTest = "OU=PrismaOu";
        this.ldaps.enableDisableUser(usernameTest, ouBaseTest, true);

        String searchFilter = "(&(objectClass=user)(sAMAccountName=" + usernameTest + "))";
        verify(this.connection, times(1)).search(eq(ouBaseTest), eq(searchFilter), argThat(searchControls -> {
            Assertions.assertEquals(SearchControls.SUBTREE_SCOPE, searchControls.getSearchScope());
            return true;
        }));
        verify(resultsMock, times(1)).hasMore();
        verify(resultsMock, times(1)).next();
        verify(this.connection,  times(1)).modifyAttributes(eq(strObjectResult), any(ModificationItem[].class));
    }

    @Test
    public void testEnableDisableUser_False() throws NamingException {
        NamingEnumeration<SearchResult> resultsMock = mock(NamingEnumeration.class);
        when(resultsMock.hasMore()).thenReturn(true);
        BasicAttributes attrs = new BasicAttributes();
        String usernameTest = "usernameTest";
        attrs.put(new BasicAttribute("sAMAccountName", usernameTest));
        String strObjectResult = "cn=usernameTest,ou=PrismaOu,dc=net02,dc=com,dc=ar";
        attrs.put(new BasicAttribute("distinguishedName", strObjectResult));
        when(resultsMock.next()).thenReturn(new SearchResult(strObjectResult, strObjectResult, attrs));
        when(this.connection.search(anyString(), anyString(), any(SearchControls.class))).thenReturn(resultsMock);
        doNothing().when(this.connection).modifyAttributes(anyString(), any(ModificationItem[].class));

        String ouBaseTest = "OU=PrismaOu";
        this.ldaps.enableDisableUser(usernameTest, ouBaseTest, false);

        String searchFilter = "(&(objectClass=user)(sAMAccountName=" + usernameTest + "))";
        verify(this.connection, times(1)).search(eq(ouBaseTest), eq(searchFilter), argThat(searchControls -> {
            Assertions.assertEquals(SearchControls.SUBTREE_SCOPE, searchControls.getSearchScope());
            return true;
        }));
        verify(resultsMock, times(1)).hasMore();
        verify(resultsMock, times(1)).next();
        verify(this.connection,  times(1)).modifyAttributes(eq(strObjectResult), any(ModificationItem[].class));
    }

    @Test
    public void testEnableDisableUser_NotUser() throws NamingException {
        NamingEnumeration<SearchResult> resultsMock = mock(NamingEnumeration.class);
        when(resultsMock.hasMore()).thenReturn(true, false);
        BasicAttributes attrs = new BasicAttributes();
        String usernameTest = "usernameTest";
        attrs.put(new BasicAttribute("sAMAccountName", "otherUsername"));
        String strObjectResult = "cn=usernameTest,ou=PrismaOu,dc=net02,dc=com,dc=ar";
        attrs.put(new BasicAttribute("distinguishedName", strObjectResult));
        when(resultsMock.next()).thenReturn(new SearchResult(strObjectResult, strObjectResult, attrs));
        when(this.connection.search(anyString(), anyString(), any(SearchControls.class))).thenReturn(resultsMock);
        doNothing().when(this.connection).modifyAttributes(anyString(), any(ModificationItem[].class));

        String ouBaseTest = "OU=PrismaOu";
        NamingException actualResponse = Assertions.assertThrows(NamingException.class, () -> this.ldaps.enableDisableUser(usernameTest, ouBaseTest, false));

        Assertions.assertEquals("User not found", actualResponse.getMessage());
        String searchFilter = "(&(objectClass=user)(sAMAccountName=" + usernameTest + "))";
        verify(this.connection, times(1)).search(eq(ouBaseTest), eq(searchFilter), argThat(searchControls -> {
            Assertions.assertEquals(SearchControls.SUBTREE_SCOPE, searchControls.getSearchScope());
            return true;
        }));
        verify(resultsMock, times(2)).hasMore();
        verify(resultsMock, times(1)).next();
        verify(this.connection,  times(0)).modifyAttributes(eq(strObjectResult), any(ModificationItem[].class));
    }

    @Test
    public void testEnableDisableUser_NotResult() throws NamingException {
        NamingEnumeration<SearchResult> resultsMock = mock(NamingEnumeration.class);
        when(resultsMock.hasMore()).thenReturn(false);
        BasicAttributes attrs = new BasicAttributes();
        String usernameTest = "usernameTest";
        attrs.put(new BasicAttribute("sAMAccountName", usernameTest));
        String strObjectResult = "cn=usernameTest,ou=PrismaOu,dc=net02,dc=com,dc=ar";
        attrs.put(new BasicAttribute("distinguishedName", strObjectResult));
        when(resultsMock.next()).thenReturn(new SearchResult(strObjectResult, strObjectResult, attrs));
        when(this.connection.search(anyString(), anyString(), any(SearchControls.class))).thenReturn(resultsMock);
        doNothing().when(this.connection).modifyAttributes(anyString(), any(ModificationItem[].class));

        String ouBaseTest = "OU=PrismaOu";
        NamingException actualResponse = Assertions.assertThrows(NamingException.class, () -> this.ldaps.enableDisableUser(usernameTest, ouBaseTest, false));

        Assertions.assertEquals("User not found", actualResponse.getMessage());
        String searchFilter = "(&(objectClass=user)(sAMAccountName=" + usernameTest + "))";
        verify(this.connection, times(1)).search(eq(ouBaseTest), eq(searchFilter), argThat(searchControls -> {
            Assertions.assertEquals(SearchControls.SUBTREE_SCOPE, searchControls.getSearchScope());
            return true;
        }));
        verify(resultsMock, times(1)).hasMore();
        verify(resultsMock, times(0)).next();
        verify(this.connection,  times(0)).modifyAttributes(eq(strObjectResult), any(ModificationItem[].class));
    }

    @Test
    public void testGetUsers() throws NamingException {
        NamingEnumeration<SearchResult> resultsMock = mock(NamingEnumeration.class);
        when(resultsMock.hasMore()).thenReturn(true, false);
        BasicAttributes attrs = new BasicAttributes();
        String usernameTest = "usernameTest";
        attrs.put(new BasicAttribute("sAMAccountName", usernameTest));
        String strObjectResult = "cn=usernameTest,ou=PrismaOu,dc=net02,dc=com,dc=ar";
        attrs.put(new BasicAttribute("distinguishedName", strObjectResult));
        when(resultsMock.next()).thenReturn(new SearchResult(strObjectResult, strObjectResult, attrs));
        when(this.connection.search(anyString(), anyString(), any(SearchControls.class))).thenReturn(resultsMock);

        String ouBaseTest = "OU=PrismaOu";
        List<LdapUser> actualResponse = this.ldaps.getUsers(ouBaseTest, usernameTest);

        Assertions.assertEquals(1, actualResponse.size());
        Assertions.assertEquals(usernameTest, actualResponse.get(0).getSamAccountName());
        Assertions.assertEquals(strObjectResult, actualResponse.get(0).getDistinguishedName());
        String searchFilter = "(&(objectClass=user)(sAMAccountName=" + usernameTest + "))";
        verify(this.connection, times(1)).search(eq(ouBaseTest), eq(searchFilter), argThat(searchControls -> {
            Assertions.assertEquals(SearchControls.SUBTREE_SCOPE, searchControls.getSearchScope());
            return true;
        }));
        verify(resultsMock, times(2)).hasMore();
        verify(resultsMock, times(1)).next();
    }

    @Test
    public void testGetUsers_All() throws NamingException {
        NamingEnumeration<SearchResult> resultsMock = mock(NamingEnumeration.class);
        when(resultsMock.hasMore()).thenReturn(true, false);
        BasicAttributes attrs = new BasicAttributes();
        String usernameTest = "usernameTest";
        attrs.put(new BasicAttribute("sAMAccountName", usernameTest));
        String strObjectResult = "cn=usernameTest,ou=PrismaOu,dc=net02,dc=com,dc=ar";
        attrs.put(new BasicAttribute("distinguishedName", strObjectResult));
        when(resultsMock.next()).thenReturn(new SearchResult(strObjectResult, strObjectResult, attrs));
        when(this.connection.search(anyString(), anyString(), any(SearchControls.class))).thenReturn(resultsMock);

        String ouBaseTest = "OU=PrismaOu";
        List<LdapUser> actualResponse = this.ldaps.getUsers(ouBaseTest, null);

        Assertions.assertEquals(1, actualResponse.size());
        Assertions.assertEquals(usernameTest, actualResponse.get(0).getSamAccountName());
        Assertions.assertEquals(strObjectResult, actualResponse.get(0).getDistinguishedName());
        String searchFilter = "(&(objectClass=user))";
        verify(this.connection, times(1)).search(eq(ouBaseTest), eq(searchFilter), argThat(searchControls -> {
            Assertions.assertEquals(SearchControls.SUBTREE_SCOPE, searchControls.getSearchScope());
            return true;
        }));
        verify(resultsMock, times(2)).hasMore();
        verify(resultsMock, times(1)).next();
    }

    @Test
    public void testGetOus() throws NamingException {
        NamingEnumeration<SearchResult> resultsMock = mock(NamingEnumeration.class);
        when(resultsMock.hasMore()).thenReturn(true, false);
        BasicAttributes attrs = new BasicAttributes();
        String strObjectResult = "ou=PrismaOu,dc=net02,dc=com,dc=ar";
        attrs.put(new BasicAttribute("distinguishedName", strObjectResult));
        when(resultsMock.next()).thenReturn(new SearchResult(strObjectResult, strObjectResult, attrs));
        String ouBaseTest = "OU=PrismaOu";
        String searchOuFilter = "(&(objectClass=organizationalUnit))";
        when(this.connection.search(eq(ouBaseTest), eq(searchOuFilter), argThat(searchControls -> {
            Assertions.assertEquals(SearchControls.ONELEVEL_SCOPE, searchControls.getSearchScope());
            return true;
        }))).thenReturn(resultsMock);

        List<Ou> actualResponse = this.ldaps.getOus(ouBaseTest, false);

        Assertions.assertEquals(1, actualResponse.size());
        Assertions.assertNull(actualResponse.get(0).getUsers());
        Assertions.assertEquals(strObjectResult, actualResponse.get(0).getDistinguishedName());
        verify(this.connection, times(1)).search(eq(ouBaseTest), eq(searchOuFilter), argThat(searchControls -> {
            Assertions.assertEquals(SearchControls.ONELEVEL_SCOPE, searchControls.getSearchScope());
            return true;
        }));
        verify(resultsMock, times(2)).hasMore();
        verify(resultsMock, times(1)).next();
    }

    @Test
    public void testGetOus_Users() throws NamingException {
        NamingEnumeration<SearchResult> resultsMock = mock(NamingEnumeration.class);
        when(resultsMock.hasMore()).thenReturn(true, false);
        BasicAttributes attrs = new BasicAttributes();
        String strObjectResult = "ou=PrismaOu,dc=net02,dc=com,dc=ar";
        attrs.put(new BasicAttribute("distinguishedName", strObjectResult));
        when(resultsMock.next()).thenReturn(new SearchResult(strObjectResult, strObjectResult, attrs));
        String ouBaseTest = "OU=PrismaOu";
        String searchOuFilter = "(&(objectClass=organizationalUnit))";
        when(this.connection.search(eq(ouBaseTest), eq(searchOuFilter), argThat(searchControls -> {
            Assertions.assertEquals(SearchControls.ONELEVEL_SCOPE, searchControls.getSearchScope());
            return true;
        }))).thenReturn(resultsMock);
        NamingEnumeration<SearchResult> resultsUserMock = mock(NamingEnumeration.class);
        when(resultsUserMock.hasMore()).thenReturn(false);
        when(resultsUserMock.next()).thenReturn(null);
        String searchUsersFilter = "(&(objectClass=user))";
        when(this.connection.search(eq(strObjectResult), eq(searchUsersFilter), argThat(searchControls -> {
            Assertions.assertEquals(SearchControls.SUBTREE_SCOPE, searchControls.getSearchScope());
            return true;
        }))).thenReturn(resultsUserMock);

        List<Ou> actualResponse = this.ldaps.getOus(ouBaseTest, true);

        Assertions.assertEquals(1, actualResponse.size());
        Assertions.assertNotNull(actualResponse.get(0).getUsers());
        Assertions.assertEquals(0, actualResponse.get(0).getUsers().size());
        Assertions.assertEquals(strObjectResult, actualResponse.get(0).getDistinguishedName());
        verify(this.connection, times(1)).search(eq(ouBaseTest), eq(searchOuFilter), argThat(searchControls -> {
            Assertions.assertEquals(SearchControls.ONELEVEL_SCOPE, searchControls.getSearchScope());
            return true;
        }));
        verify(this.connection, times(1)).search(eq(strObjectResult), eq(searchUsersFilter), argThat(searchControls -> {
            Assertions.assertEquals(SearchControls.SUBTREE_SCOPE, searchControls.getSearchScope());
            return true;
        }));
        verify(resultsMock, times(2)).hasMore();
        verify(resultsMock, times(1)).next();
        verify(resultsUserMock, times(1)).hasMore();
        verify(resultsUserMock, times(0)).next();
    }

    @Test
    public void testClose() throws NamingException {
        doNothing().when(this.connection).close();

        this.ldaps.close();

        verify(this.connection, times(1)).close();
    }

    @Test
    public void testClose_Error() throws NamingException {
        doThrow(new NamingException("Close Error Test")).when(this.connection).close();

        this.ldaps.close();

        verify(this.connection, times(1)).close();
    }

    @Test
    public void testGetUser() throws NamingException {
        NamingEnumeration<SearchResult> resultsMock = mock(NamingEnumeration.class);
        when(resultsMock.hasMore()).thenReturn(true, false);
        BasicAttributes attrs = new BasicAttributes();
        String usernameTest = "usernameTest";
        attrs.put(new BasicAttribute("sAMAccountName", usernameTest));
        String strObjectResult = "cn=usernameTest,ou=PrismaOu,dc=net02,dc=com,dc=ar";
        attrs.put(new BasicAttribute("distinguishedName", strObjectResult));
        when(resultsMock.next()).thenReturn(new SearchResult(strObjectResult, strObjectResult, attrs));
        when(this.connection.search(anyString(), anyString(), any(SearchControls.class))).thenReturn(resultsMock);

        String ouBaseTest = "OU=PrismaOu";
        LdapUser actualResponse = this.ldaps.getUser(ouBaseTest, usernameTest);

        Assertions.assertNotNull(actualResponse);
        Assertions.assertEquals(usernameTest, actualResponse.getSamAccountName());
        Assertions.assertEquals(strObjectResult, actualResponse.getDistinguishedName());
        String searchFilter = "(&(objectClass=user)(sAMAccountName=" + usernameTest + "))";
        verify(this.connection, times(1)).search(eq(ouBaseTest), eq(searchFilter), argThat(searchControls -> {
            Assertions.assertEquals(SearchControls.SUBTREE_SCOPE, searchControls.getSearchScope());
            return true;
        }));
        verify(resultsMock, times(2)).hasMore();
        verify(resultsMock, times(1)).next();
    }

    @Test
    public void testFindGroup() throws NamingException {
        NamingEnumeration<SearchResult> resultsMock = mock(NamingEnumeration.class);
        when(resultsMock.hasMore()).thenReturn(true, false);
        BasicAttributes attrs = new BasicAttributes();
        String groupNameTest = "GS.OP.test";
        attrs.put(new BasicAttribute("sAMAccountName", groupNameTest));
        String strObjectResult = "cn=GS.OP.test,ou=PrismaOu,dc=net02,dc=com,dc=ar";
        attrs.put(new BasicAttribute("distinguishedName", strObjectResult));
        when(resultsMock.next()).thenReturn(new SearchResult(strObjectResult, strObjectResult, attrs));
        when(this.connection.search(anyString(), anyString(), any(SearchControls.class))).thenReturn(resultsMock);

        String ouBaseTest = "OU=PrismaOu";
        LdapGroup actualResponse = this.ldaps.findGroup(groupNameTest, ouBaseTest, SearchControls.ONELEVEL_SCOPE);

        Assertions.assertNotNull(actualResponse);
        Assertions.assertEquals(groupNameTest, actualResponse.getSamAccountName());
        Assertions.assertEquals(strObjectResult, actualResponse.getDistinguishedName());
        String searchFilter = "(&(objectClass=group)(cn=" + groupNameTest + "))";
        verify(this.connection, times(1)).search(eq(ouBaseTest), eq(searchFilter), argThat(searchControls -> {
            Assertions.assertEquals(SearchControls.ONELEVEL_SCOPE, searchControls.getSearchScope());
            return true;
        }));
        verify(resultsMock, times(2)).hasMore();
        verify(resultsMock, times(1)).next();
    }

    @Test
    public void testFindGroup_LevelNull() throws NamingException {
        NamingEnumeration<SearchResult> resultsMock = mock(NamingEnumeration.class);
        when(resultsMock.hasMore()).thenReturn(true, false);
        BasicAttributes attrs = new BasicAttributes();
        String groupNameTest = "GS.OP.test";
        attrs.put(new BasicAttribute("sAMAccountName", groupNameTest));
        String strObjectResult = "cn=GS.OP.test,ou=PrismaOu,dc=net02,dc=com,dc=ar";
        attrs.put(new BasicAttribute("distinguishedName", strObjectResult));
        when(resultsMock.next()).thenReturn(new SearchResult(strObjectResult, strObjectResult, attrs));
        when(this.connection.search(anyString(), anyString(), any(SearchControls.class))).thenReturn(resultsMock);

        String ouBaseTest = "OU=PrismaOu";
        LdapGroup actualResponse = this.ldaps.findGroup(groupNameTest, ouBaseTest, null);

        Assertions.assertNotNull(actualResponse);
        Assertions.assertEquals(groupNameTest, actualResponse.getSamAccountName());
        Assertions.assertEquals(strObjectResult, actualResponse.getDistinguishedName());
        String searchFilter = "(&(objectClass=group)(cn=" + groupNameTest + "))";
        verify(this.connection, times(1)).search(eq(ouBaseTest), eq(searchFilter), argThat(searchControls -> {
            Assertions.assertEquals(SearchControls.SUBTREE_SCOPE, searchControls.getSearchScope());
            return true;
        }));
        verify(resultsMock, times(2)).hasMore();
        verify(resultsMock, times(1)).next();
    }

    @Test
    public void testFindGroup_LevelNegative() throws NamingException {
        NamingEnumeration<SearchResult> resultsMock = mock(NamingEnumeration.class);
        when(resultsMock.hasMore()).thenReturn(true, false);
        BasicAttributes attrs = new BasicAttributes();
        String groupNameTest = "GS.OP.test";
        attrs.put(new BasicAttribute("sAMAccountName", groupNameTest));
        String strObjectResult = "cn=GS.OP.test,ou=PrismaOu,dc=net02,dc=com,dc=ar";
        attrs.put(new BasicAttribute("distinguishedName", strObjectResult));
        when(resultsMock.next()).thenReturn(new SearchResult(strObjectResult, strObjectResult, attrs));
        when(this.connection.search(anyString(), anyString(), any(SearchControls.class))).thenReturn(resultsMock);

        String ouBaseTest = "OU=PrismaOu";
        LdapGroup actualResponse = this.ldaps.findGroup(groupNameTest, ouBaseTest, -1);

        Assertions.assertNotNull(actualResponse);
        Assertions.assertEquals(groupNameTest, actualResponse.getSamAccountName());
        Assertions.assertEquals(strObjectResult, actualResponse.getDistinguishedName());
        String searchFilter = "(&(objectClass=group)(cn=" + groupNameTest + "))";
        verify(this.connection, times(1)).search(eq(ouBaseTest), eq(searchFilter), argThat(searchControls -> {
            Assertions.assertEquals(SearchControls.SUBTREE_SCOPE, searchControls.getSearchScope());
            return true;
        }));
        verify(resultsMock, times(2)).hasMore();
        verify(resultsMock, times(1)).next();
    }

    @Test
    public void testFindGroup_LevelThree() throws NamingException {
        NamingEnumeration<SearchResult> resultsMock = mock(NamingEnumeration.class);
        when(resultsMock.hasMore()).thenReturn(true, false);
        BasicAttributes attrs = new BasicAttributes();
        String groupNameTest = "GS.OP.test";
        attrs.put(new BasicAttribute("sAMAccountName", groupNameTest));
        String strObjectResult = "cn=GS.OP.test,ou=PrismaOu,dc=net02,dc=com,dc=ar";
        attrs.put(new BasicAttribute("distinguishedName", strObjectResult));
        when(resultsMock.next()).thenReturn(new SearchResult(strObjectResult, strObjectResult, attrs));
        when(this.connection.search(anyString(), anyString(), any(SearchControls.class))).thenReturn(resultsMock);

        String ouBaseTest = "OU=PrismaOu";
        LdapGroup actualResponse = this.ldaps.findGroup(groupNameTest, ouBaseTest, 3);

        Assertions.assertNotNull(actualResponse);
        Assertions.assertEquals(groupNameTest, actualResponse.getSamAccountName());
        Assertions.assertEquals(strObjectResult, actualResponse.getDistinguishedName());
        String searchFilter = "(&(objectClass=group)(cn=" + groupNameTest + "))";
        verify(this.connection, times(1)).search(eq(ouBaseTest), eq(searchFilter), argThat(searchControls -> {
            Assertions.assertEquals(SearchControls.SUBTREE_SCOPE, searchControls.getSearchScope());
            return true;
        }));
        verify(resultsMock, times(2)).hasMore();
        verify(resultsMock, times(1)).next();
    }

    @Test
    public void testFindUsersByGroup() throws NamingException {
        NamingEnumeration<SearchResult> resultsMock = mock(NamingEnumeration.class);
        when(resultsMock.hasMore()).thenReturn(true, false);
        BasicAttributes attrs = new BasicAttributes();
        String groupNameTest = "GS.OP.test";
        attrs.put(new BasicAttribute("sAMAccountName", groupNameTest));
        String dcOuBase = "OU=PrismaOu,DC=net02,DC=com,DC=ar";
        String strObjectResult = "CN=GS.OP.test," + dcOuBase;
        attrs.put(new BasicAttribute("distinguishedName", strObjectResult));
        String usernameTest = "usernameTest";
        String distinguishedNameUser = "CN=" + usernameTest + "," + dcOuBase;
        attrs.put(new BasicAttribute("member", distinguishedNameUser));
        when(resultsMock.next()).thenReturn(new SearchResult(strObjectResult, strObjectResult, attrs));
        String searchFilter = "(&(objectClass=group)(cn=" + groupNameTest + "))";
        String ouBaseTest = "OU=PrismaOu";
        when(this.connection.search(eq(ouBaseTest), eq(searchFilter), argThat(searchControls -> {
            Assertions.assertEquals(SearchControls.ONELEVEL_SCOPE, searchControls.getSearchScope());
            return true;
        }))).thenReturn(resultsMock);

        NamingEnumeration<SearchResult> resultsUserMock = mock(NamingEnumeration.class);
        when(resultsUserMock.hasMore()).thenReturn(true, false);
        BasicAttributes userAttrs = new BasicAttributes();
        userAttrs.put(new BasicAttribute("sAMAccountName", usernameTest));
        userAttrs.put(new BasicAttribute("distinguishedName", distinguishedNameUser));
        when(resultsUserMock.next()).thenReturn(new SearchResult(strObjectResult, strObjectResult, userAttrs));
        String searchUserFilter = "(&(objectClass=user)(distinguishedName=" + distinguishedNameUser + "))";
        when(this.connection.search(eq(dcOuBase), eq(searchUserFilter), argThat(searchControls -> {
            Assertions.assertEquals(SearchControls.SUBTREE_SCOPE, searchControls.getSearchScope());
            return true;
        }))).thenReturn(resultsUserMock);

        List<LdapUser> actualResponse = this.ldaps.findUsersByGroup(groupNameTest, ouBaseTest, SearchControls.ONELEVEL_SCOPE);

        Assertions.assertEquals(1, actualResponse.size());
        Assertions.assertEquals(usernameTest, actualResponse.get(0).getSamAccountName());
        Assertions.assertEquals(distinguishedNameUser, actualResponse.get(0).getDistinguishedName());
        verify(this.connection, times(1)).search(eq(ouBaseTest), eq(searchFilter), argThat(searchControls -> {
            Assertions.assertEquals(SearchControls.ONELEVEL_SCOPE, searchControls.getSearchScope());
            return true;
        }));
        verify(resultsMock, times(2)).hasMore();
        verify(resultsMock, times(1)).next();
        verify(this.connection, times(1)).search(eq(dcOuBase), eq(searchUserFilter), argThat(searchControls -> {
            Assertions.assertEquals(SearchControls.SUBTREE_SCOPE, searchControls.getSearchScope());
            return true;
        }));
        verify(resultsUserMock, times(2)).hasMore();
        verify(resultsUserMock, times(1)).next();
    }

    @Test
    public void testFindUsersByGroup_Null() throws NamingException {
        NamingEnumeration<SearchResult> resultsMock = mock(NamingEnumeration.class);
        when(resultsMock.hasMore()).thenReturn(false);
        BasicAttributes attrs = new BasicAttributes();
        String groupNameTest = "GS.OP.test";
        attrs.put(new BasicAttribute("sAMAccountName", groupNameTest));
        String dcOuBase = "OU=PrismaOu,DC=net02,DC=com,DC=ar";
        String strObjectResult = "CN=GS.OP.test," + dcOuBase;
        attrs.put(new BasicAttribute("distinguishedName", strObjectResult));
        String usernameTest = "usernameTest";
        String distinguishedNameUser = "CN=" + usernameTest + "," + dcOuBase;
        attrs.put(new BasicAttribute("member", distinguishedNameUser));
        when(resultsMock.next()).thenReturn(new SearchResult(strObjectResult, strObjectResult, attrs));
        String searchFilter = "(&(objectClass=group)(cn=" + groupNameTest + "))";
        String ouBaseTest = "OU=PrismaOu";
        when(this.connection.search(eq(ouBaseTest), eq(searchFilter), argThat(searchControls -> {
            Assertions.assertEquals(SearchControls.ONELEVEL_SCOPE, searchControls.getSearchScope());
            return true;
        }))).thenReturn(resultsMock);

        NamingEnumeration<SearchResult> resultsUserMock = mock(NamingEnumeration.class);
        when(resultsUserMock.hasMore()).thenReturn(true, false);
        BasicAttributes userAttrs = new BasicAttributes();
        userAttrs.put(new BasicAttribute("sAMAccountName", usernameTest));
        userAttrs.put(new BasicAttribute("distinguishedName", distinguishedNameUser));
        when(resultsUserMock.next()).thenReturn(new SearchResult(strObjectResult, strObjectResult, userAttrs));
        String searchUserFilter = "(&(objectClass=user)(distinguishedName=" + distinguishedNameUser + "))";
        when(this.connection.search(eq(dcOuBase), eq(searchUserFilter), argThat(searchControls -> {
            Assertions.assertEquals(SearchControls.SUBTREE_SCOPE, searchControls.getSearchScope());
            return true;
        }))).thenReturn(resultsUserMock);

        List<LdapUser> actualResponse = this.ldaps.findUsersByGroup(groupNameTest, ouBaseTest, SearchControls.ONELEVEL_SCOPE);

        Assertions.assertEquals(0, actualResponse.size());
        verify(this.connection, times(1)).search(eq(ouBaseTest), eq(searchFilter), argThat(searchControls -> {
            Assertions.assertEquals(SearchControls.ONELEVEL_SCOPE, searchControls.getSearchScope());
            return true;
        }));
        verify(resultsMock, times(1)).hasMore();
        verify(resultsMock, times(0)).next();
        verify(this.connection, times(0)).search(eq(dcOuBase), eq(searchUserFilter), argThat(searchControls -> {
            Assertions.assertEquals(SearchControls.SUBTREE_SCOPE, searchControls.getSearchScope());
            return true;
        }));
        verify(resultsUserMock, times(0)).hasMore();
        verify(resultsUserMock, times(0)).next();
    }

    @Test
    public void testUnlockUser() throws NamingException {
        NamingEnumeration<SearchResult> resultsMock = mock(NamingEnumeration.class);
        when(resultsMock.hasMore()).thenReturn(true);
        BasicAttributes attrs = new BasicAttributes();
        String usernameTest = "usernameTest";
        attrs.put(new BasicAttribute("sAMAccountName", usernameTest));
        String strObjectResult = "CN=usernameTest,OU=PrismaOu,DC=net02,DC=com,DC=ar";
        attrs.put(new BasicAttribute("distinguishedName", strObjectResult));
        when(resultsMock.next()).thenReturn(new SearchResult(strObjectResult, strObjectResult, attrs));
        when(this.connection.search(anyString(), anyString(), any(SearchControls.class))).thenReturn(resultsMock);
        doNothing().when(this.connection).modifyAttributes(anyString(), any(ModificationItem[].class));

        String ouBaseTest = "OU=PrismaOu";
        this.ldaps.unlockUser(ouBaseTest, usernameTest);

        String searchFilter = "(&(objectClass=user)(sAMAccountName=" + usernameTest + "))";
        verify(this.connection, times(1)).search(eq(ouBaseTest), eq(searchFilter), argThat(searchControls -> {
            Assertions.assertEquals(SearchControls.SUBTREE_SCOPE, searchControls.getSearchScope());
            return true;
        }));
        verify(resultsMock, times(1)).hasMore();
        verify(resultsMock, times(1)).next();
        verify(this.connection,  times(1)).modifyAttributes(anyString(), any(ModificationItem[].class));
    }

    @Test
    public void testUnlockUser_NoMore() throws NamingException {
        NamingEnumeration<SearchResult> resultsMock = mock(NamingEnumeration.class);
        when(resultsMock.hasMore()).thenReturn(false);
        BasicAttributes attrs = new BasicAttributes();
        String usernameTest = "usernameTest";
        attrs.put(new BasicAttribute("sAMAccountName", usernameTest));
        String strObjectResult = "CN=usernameTest,OU=PrismaOu,DC=net02,DC=com,DC=ar";
        attrs.put(new BasicAttribute("distinguishedName", strObjectResult));
        when(resultsMock.next()).thenReturn(new SearchResult(strObjectResult, strObjectResult, attrs));
        when(this.connection.search(anyString(), anyString(), any(SearchControls.class))).thenReturn(resultsMock);
        doNothing().when(this.connection).modifyAttributes(anyString(), any(ModificationItem[].class));

        String ouBaseTest = "OU=PrismaOu";
        NamingException actualResponse = Assertions.assertThrows(NamingException.class,
                () -> this.ldaps.unlockUser(ouBaseTest, usernameTest));

        Assertions.assertEquals("User not found", actualResponse.getMessage());
        String searchFilter = "(&(objectClass=user)(sAMAccountName=" + usernameTest + "))";
        verify(this.connection, times(1)).search(eq(ouBaseTest), eq(searchFilter), argThat(searchControls -> {
            Assertions.assertEquals(SearchControls.SUBTREE_SCOPE, searchControls.getSearchScope());
            return true;
        }));
        verify(resultsMock, times(1)).hasMore();
        verify(resultsMock, times(0)).next();
        verify(this.connection,  times(0)).modifyAttributes(anyString(), any(ModificationItem[].class));
    }

    @Test
    public void testUnlockUser_NoAttr() throws NamingException {
        NamingEnumeration<SearchResult> resultsMock = mock(NamingEnumeration.class);
        when(resultsMock.hasMore()).thenReturn(true, false);
        BasicAttributes attrs = new BasicAttributes();
        String usernameTest = "usernameTest";
        attrs.put(new BasicAttribute("sAMAccountName", "otherUsernameTest"));
        String strObjectResult = "CN=usernameTest,OU=PrismaOu,DC=net02,DC=com,DC=ar";
        attrs.put(new BasicAttribute("distinguishedName", strObjectResult));
        when(resultsMock.next()).thenReturn(new SearchResult(strObjectResult, strObjectResult, attrs));
        when(this.connection.search(anyString(), anyString(), any(SearchControls.class))).thenReturn(resultsMock);
        doNothing().when(this.connection).modifyAttributes(anyString(), any(ModificationItem[].class));

        String ouBaseTest = "OU=PrismaOu";
        NamingException actualResponse = Assertions.assertThrows(NamingException.class,
                () -> this.ldaps.unlockUser(ouBaseTest, usernameTest));

        Assertions.assertEquals("User not found", actualResponse.getMessage());
        String searchFilter = "(&(objectClass=user)(sAMAccountName=" + usernameTest + "))";
        verify(this.connection, times(1)).search(eq(ouBaseTest), eq(searchFilter), argThat(searchControls -> {
            Assertions.assertEquals(SearchControls.SUBTREE_SCOPE, searchControls.getSearchScope());
            return true;
        }));
        verify(resultsMock, times(2)).hasMore();
        verify(resultsMock, times(1)).next();
        verify(this.connection,  times(0)).modifyAttributes(anyString(), any(ModificationItem[].class));
    }

}
