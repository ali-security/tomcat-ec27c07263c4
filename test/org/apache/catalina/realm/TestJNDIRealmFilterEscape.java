/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.catalina.realm;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import javax.naming.Name;
import javax.naming.NameParser;
import javax.naming.NamingEnumeration;
import javax.naming.NamingException;
import javax.naming.directory.BasicAttributes;
import javax.naming.directory.InitialDirContext;
import javax.naming.directory.SearchControls;
import javax.naming.directory.SearchResult;
import javax.naming.ldap.LdapName;

import org.junit.Assert;
import org.junit.Test;

import org.apache.juli.logging.LogFactory;

/**
 * Tests for CVE-2021-30640. User provided values (and values returned by the
 * directory) must be escaped before they are used to construct LDAP DNs and
 * search filters so that a user name or group name containing characters with
 * special meaning (e.g. a wildcard) can not be used to match a different
 * user or group.
 */
public class TestJNDIRealmFilterEscape {

    private static final String USER_PATTERN = "cn={0},ou=people,dc=example,dc=com";


    @Test
    public void testUserSearchWildcard() throws Exception {
        Assert.assertEquals("(uid=\\2a)", doUserSearch("*"));
    }


    @Test
    public void testUserSearchPartialWildcard() throws Exception {
        // Without escaping "*est" would match the entry for user "test"
        Assert.assertEquals("(uid=\\2aest)", doUserSearch("*est"));
    }


    @Test
    public void testUserSearchFilterInjection() throws Exception {
        Assert.assertEquals("(uid=admin\\29\\28|\\28uid=\\2a)", doUserSearch("admin)(|(uid=*"));
    }


    @Test
    public void testUserSearchBackslashAndNul() throws Exception {
        Assert.assertEquals("(uid=a\\5cb\\00c)", doUserSearch("a\\b\0c"));
    }


    @Test
    public void testUserSearchNoEscapingRequired() throws Exception {
        Assert.assertEquals("(uid=bob)", doUserSearch("bob"));
    }


    @Test
    public void testDoFilterEscapingNull() {
        Assert.assertNull(new JNDIRealm().doFilterEscaping(null));
    }


    @Test
    public void testDoAttributeValueEscapingNull() {
        Assert.assertNull(new JNDIRealm().doAttributeValueEscaping(null));
    }


    @Test
    public void testDoRFC2254EncodingSameAsFilterEscaping() {
        JNDIRealm realm = new JNDIRealm();
        String input = "a*b(c)d\\e\0f";
        Assert.assertEquals(realm.doFilterEscaping(input), realm.doRFC2254Encoding(input));
    }


    @Test
    public void testUserPatternDnInjection() throws Exception {
        // Without escaping the user name would select an entry in a different
        // part of the directory tree
        Assert.assertEquals("cn=admin\\2Cou=admins,ou=people,dc=example,dc=com",
                doUserPattern("admin,ou=admins"));
    }


    @Test
    public void testUserPatternSpecialCharacters() throws Exception {
        Assert.assertEquals("cn=\\3C\\3E\\2B=\\22#\\3B\\2Crrr,ou=people,dc=example,dc=com",
                doUserPattern("<>+=\"#;,rrr"));
        Assert.assertEquals("cn=\\20test\\20,ou=people,dc=example,dc=com",
                doUserPattern(" test "));
        Assert.assertEquals("cn=\\23test,ou=people,dc=example,dc=com",
                doUserPattern("#test"));
    }


    @Test
    public void testUserPatternNoEscapingRequired() throws Exception {
        Assert.assertEquals("cn=bob,ou=people,dc=example,dc=com", doUserPattern("bob"));
    }


    @Test
    public void testRoleSearchFilterEscaping() throws Exception {
        JNDIRealm realm = createRealm();
        realm.setRoleName("cn");
        realm.setRoleSearch("(|(member={0})(memberUid={1})(uid={2}))");

        FakeDirContext context = new FakeDirContext();

        JNDIRealm.User user = new JNDIRealm.User("t;x*", "cn=t\\;x*,ou=people,dc=example,dc=com", null,
                null, "id*)(cn=*");
        List<String> roles = realm.getRoles(context, user);

        Assert.assertNotNull(roles);
        Assert.assertEquals(0, roles.size());
        Assert.assertEquals(1, context.filters.size());
        Assert.assertEquals("(|(member=cn=t\\5c;x\\2a,ou=people,dc=example,dc=com)" +
                "(memberUid=t\\5c3Bx\\2a)(uid=id\\2a\\29\\28cn=\\2a))", context.filters.get(0));
    }


    @Test
    public void testRoleSearchUserWildcard() throws Exception {
        JNDIRealm realm = createRealm();
        realm.setRoleName("cn");
        realm.setRoleSearch("(memberUid={1})");

        FakeDirContext context = new FakeDirContext();
        // A wildcard in the user name must not match the groups of other users
        context.addResult("(memberUid=*)", new SearchResult("cn=admins", null,
                new BasicAttributes("cn", "admins", true), true));

        JNDIRealm.User user = new JNDIRealm.User("*", "cn=\\2A,ou=people,dc=example,dc=com", null, null, null);
        List<String> roles = realm.getRoles(context, user);

        Assert.assertEquals("(memberUid=\\2a)", context.filters.get(0));
        Assert.assertNotNull(roles);
        Assert.assertFalse(roles.contains("admins"));
    }


    @Test
    public void testNestedRoleSearchFilterEscaping() throws Exception {
        JNDIRealm realm = createRealm();
        realm.setRoleName("cn");
        realm.setRoleSearch("(|(member={0})(memberUid={1}))");
        realm.setRoleNested(true);

        FakeDirContext context = new FakeDirContext();
        // Direct role of the user
        context.addResult("(|(member=cn=test,ou=people,dc=example,dc=com)(memberUid=test))",
                new SearchResult("cn=TestGroup", null, new BasicAttributes("cn", "Test*Group", true), true));
        // Group that would be (incorrectly) found if the group name were used
        // in the nested search filter without escaping
        context.addResult("(|(member=cn=TestGroup)(memberUid=Test*Group))",
                new SearchResult("cn=admins", null, new BasicAttributes("cn", "admins", true), true));

        JNDIRealm.User user = new JNDIRealm.User("test", "cn=test,ou=people,dc=example,dc=com", null, null,
                null);
        List<String> roles = realm.getRoles(context, user);

        Assert.assertEquals(2, context.filters.size());
        Assert.assertEquals("(|(member=cn=TestGroup)(memberUid=Test\\2aGroup))", context.filters.get(1));
        Set<String> expected = new HashSet<>();
        expected.add("Test*Group");
        Assert.assertEquals(expected, new HashSet<>(roles));
    }


    @Test
    public void testRoleBasePatternUsedForSearchAndDn() throws Exception {
        JNDIRealm realm = createRealm();
        realm.setRoleName("cn");
        realm.setRoleSearch("(member={0})");
        realm.setRoleBase("{3},ou=people,dc=example,dc=com");
        realm.setRoleNested(true);

        FakeDirContext context = new FakeDirContext();
        // Relative results so the DN is constructed from the search base
        context.addResult("(member=cn=testsub,",
                new SearchResult("cn=TestGroup4", null, new BasicAttributes("cn", "TestGroup4", true), true));
        context.addResult("(member=cn=TestGroup4,",
                new SearchResult("cn=TestGroup5", null, new BasicAttributes("cn", "TestGroup5", true), true));

        JNDIRealm.User user = new JNDIRealm.User("testsub", "cn=testsub,ou=s\\;ub,ou=people,dc=example,dc=com",
                null, null, null);
        List<String> roles = realm.getRoles(context, user);

        Assert.assertEquals("(member=cn=testsub,ou=s\\5c;ub,ou=people,dc=example,dc=com)",
                context.filters.get(0));
        // The role base is formed from the user's DN with \<hex><hex> escaping
        // and is used for all searches
        Assert.assertEquals(3, context.bases.size());
        for (String base : context.bases) {
            Assert.assertEquals("ou=s\\3Bub,ou=people,dc=example,dc=com", base);
        }
        Set<String> expected = new HashSet<>();
        expected.add("TestGroup4");
        expected.add("TestGroup5");
        Assert.assertEquals(expected, new HashSet<>(roles));
    }


    @Test
    public void testConvertToHexEscape() {
        Assert.assertEquals("none", JNDIRealm.convertToHexEscape("none"));
        Assert.assertEquals("s\\3Bub", JNDIRealm.convertToHexEscape("s\\;ub"));
        Assert.assertEquals("\\20\\22\\23\\2B\\2C\\3B\\3C\\3D\\3E\\5C",
                JNDIRealm.convertToHexEscape("\\ \\\"\\#\\+\\,\\;\\<\\=\\>\\\\"));
        // Already hex escaped
        Assert.assertEquals("t\\3B", JNDIRealm.convertToHexEscape("t\\3B"));
        // Trailing slash
        Assert.assertEquals("t\\", JNDIRealm.convertToHexEscape("t\\"));
    }


    private static JNDIRealm createRealm() {
        JNDIRealm realm = new JNDIRealm();
        realm.containerLog = LogFactory.getLog(TestJNDIRealmFilterEscape.class);
        return realm;
    }


    private String doUserSearch(String username) throws Exception {
        JNDIRealm realm = createRealm();
        realm.setUserBase("ou=people");
        realm.setUserSearch("(uid={0})");

        FakeDirContext context = new FakeDirContext();

        Assert.assertNull(realm.getUserBySearch(context, username, null));
        Assert.assertEquals(1, context.filters.size());
        Assert.assertEquals("ou=people", context.bases.get(0));
        return context.filters.get(0);
    }


    private String doUserPattern(String username) throws Exception {
        JNDIRealm realm = createRealm();
        realm.setUserPattern(USER_PATTERN);

        // No attributes requested so the directory is not accessed
        JNDIRealm.User user = realm.getUserByPattern(null, username, null, null, 0);
        Assert.assertNotNull(user);
        Assert.assertEquals(username, user.getUserName());
        return user.getDN();
    }


    /*
     * Minimal directory context that records the searches performed and
     * returns the results configured for filters that start with the given
     * prefix.
     */
    private static class FakeDirContext extends InitialDirContext {

        private final List<String> bases = new ArrayList<>();
        private final List<String> filters = new ArrayList<>();
        private final Map<String,List<SearchResult>> results = new LinkedHashMap<>();

        public FakeDirContext() throws NamingException {
            super(true);
        }

        public void addResult(String filter, SearchResult result) {
            List<SearchResult> list = results.get(filter);
            if (list == null) {
                list = new ArrayList<>();
                results.put(filter, list);
            }
            list.add(result);
        }

        @Override
        public NamingEnumeration<SearchResult> search(String name, String filter, SearchControls cons) {
            bases.add(name);
            filters.add(filter);
            List<SearchResult> list = new ArrayList<>();
            for (Map.Entry<String,List<SearchResult>> entry : results.entrySet()) {
                if (filter.startsWith(entry.getKey())) {
                    list.addAll(entry.getValue());
                }
            }
            return new ListEnumeration(list);
        }

        @Override
        public NameParser getNameParser(String name) {
            return new NameParser() {
                @Override
                public Name parse(String n) throws NamingException {
                    return new LdapName(n);
                }
            };
        }

        @Override
        public String getNameInNamespace() {
            return "";
        }

        @Override
        public void close() {
            // NO-OP
        }
    }


    private static class ListEnumeration implements NamingEnumeration<SearchResult> {

        private final Iterator<SearchResult> iter;

        public ListEnumeration(List<SearchResult> list) {
            iter = list.iterator();
        }

        @Override
        public boolean hasMoreElements() {
            return iter.hasNext();
        }

        @Override
        public SearchResult nextElement() {
            return iter.next();
        }

        @Override
        public SearchResult next() {
            return iter.next();
        }

        @Override
        public boolean hasMore() {
            return iter.hasNext();
        }

        @Override
        public void close() {
            // NO-OP
        }
    }
}
