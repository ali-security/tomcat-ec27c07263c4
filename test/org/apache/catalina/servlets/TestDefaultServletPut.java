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
package org.apache.catalina.servlets;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

import javax.servlet.ServletContext;
import javax.servlet.http.HttpServletResponse;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.Wrapper;
import org.apache.catalina.startup.SimpleHttpClient;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.buf.ByteChunk;

/**
 * Tests for partial PUT handling in the {@link DefaultServlet}, in particular
 * the handling of the temporary file used to assemble the new content
 * (CVE-2025-24813).
 */
public class TestDefaultServletPut extends TomcatBaseTest {

    private static final String START_TEXT = "Starting text";
    private static final String START_LEN =
            Integer.toString(START_TEXT.length());
    private static final String PATCH_TEXT = "Ending *";
    private static final String PATCH_LEN =
            Integer.toString(PATCH_TEXT.length());
    private static final String END_TEXT = "Ending * text";

    private File tempDocBase;
    private Context ctxt;


    @Override
    public void setUp() throws Exception {
        super.setUp();
        tempDocBase = Files.createTempDirectory(
                getTemporaryDirectory().toPath(), "put").toFile();
        addDeleteOnTearDown(tempDocBase);
    }


    /*
     * Partial PUT must still merge the new content into the existing resource
     * and must not leave its temporary file behind.
     */
    @Test
    public void testPartialPut() throws Exception {
        startTomcat();

        File tempDir = getContextTempDir();
        Set<String> tempDirContentBefore = listTempDir(tempDir);

        // Full PUT
        Assert.assertEquals(HttpServletResponse.SC_CREATED,
                put("/test.txt", null, START_TEXT, START_LEN));

        // Partial PUT
        Assert.assertEquals(HttpServletResponse.SC_NO_CONTENT, put("/test.txt",
                "bytes 0-" + (PATCH_TEXT.length() - 1) + "/" + START_LEN,
                PATCH_TEXT, PATCH_LEN));

        Assert.assertEquals(END_TEXT, get("/test.txt"));

        // No temporary file left behind in the context's TEMPDIR
        Assert.assertEquals(tempDirContentBefore, listTempDir(tempDir));
    }


    /*
     * CVE-2025-24813: a partial PUT must not create a file in the context's
     * TEMPDIR whose name is derived from the request path. Such a file may be
     * picked up by other components that store data in TEMPDIR (e.g. the
     * FileStore used for session persistence loads <sessionId>.session from
     * TEMPDIR, giving remote code execution via deserialization).
     */
    @Test
    public void testPartialPutTempFileNameNotDerivedFromPath()
            throws Exception {
        startTomcat();

        File tempDir = getContextTempDir();
        Set<String> tempDirContentBefore = listTempDir(tempDir);

        String payload = "serialized-session-payload";
        String payloadLen = Integer.toString(payload.length());
        Assert.assertEquals(HttpServletResponse.SC_CREATED, put("/evil.session",
                "bytes 0-" + (payload.length() - 1) + "/" + payloadLen,
                payload, payloadLen));

        // Pre-fix this file would be created as "<tempdir>/.evil.session"
        // which FileStore would load for a session ID of ".evil"
        Assert.assertFalse(new File(tempDir, ".evil.session").exists());
        Assert.assertEquals(tempDirContentBefore, listTempDir(tempDir));
    }


    /*
     * CVE-2025-24813: path equivalence. Partial PUTs to /dir/secret.txt and
     * /dir.secret.txt must not share a temporary file, otherwise the content
     * of one upload is disclosed via the other resource.
     */
    @Test
    public void testPartialPutNoInformationDisclosure() throws Exception {
        startTomcat();

        String secret = "SecretPassword";
        String secretLen = Integer.toString(secret.length());

        // Security sensitive upload via partial PUT
        Assert.assertEquals(HttpServletResponse.SC_CREATED, put("/dir/secret.txt",
                "bytes 0-" + (secret.length() - 1) + "/" + secretLen,
                secret, secretLen));
        Assert.assertEquals(secret, get("/dir/secret.txt"));

        // Attacker partial PUT to an equivalent path in the public area
        Assert.assertEquals(HttpServletResponse.SC_CREATED, put("/dir.secret.txt",
                "bytes 0-0/" + secretLen, "X", "1"));

        String disclosed = get("/dir.secret.txt");
        Assert.assertFalse(disclosed, disclosed.contains("ecretPassword"));
        char[] expected = new char[secret.length()];
        expected[0] = 'X';
        Assert.assertEquals(new String(expected), disclosed);
    }


    /*
     * CVE-2025-24813: path equivalence. Content uploaded via a partial PUT to
     * /dir.secret.txt must not be injected into a later partial PUT to
     * /dir/secret.txt.
     */
    @Test
    public void testPartialPutNoContentInjection() throws Exception {
        startTomcat();

        String malicious = "MaliciousData!";
        String maliciousLen = Integer.toString(malicious.length());

        // Attacker partial PUT to the public area
        Assert.assertEquals(HttpServletResponse.SC_CREATED, put("/dir.secret.txt",
                "bytes 0-" + (malicious.length() - 1) + "/" + maliciousLen,
                malicious, maliciousLen));

        // Security sensitive upload via partial PUT to an equivalent path
        Assert.assertEquals(HttpServletResponse.SC_CREATED, put("/dir/secret.txt",
                "bytes 0-3/" + maliciousLen, "Safe", "4"));

        String uploaded = get("/dir/secret.txt");
        Assert.assertFalse(uploaded, uploaded.contains("ciousData!"));
        char[] expected = new char[malicious.length()];
        "Safe".getChars(0, 4, expected, 0);
        Assert.assertEquals(new String(expected), uploaded);
    }


    /*
     * CVE-2017-12617: a PUT to a path with a trailing '/' must not create a
     * file with the name minus the trailing '/' (e.g. a JSP that would then
     * be executed by the JSP servlet).
     */
    @Test
    public void testPutTrailingSlashDoesNotCreateFile() throws Exception {
        startTomcat();

        String body = "<% out.println(\"pwned\"); %>";
        String bodyLen = Integer.toString(body.length());

        Assert.assertEquals(HttpServletResponse.SC_CONFLICT,
                put("/evil.jsp/", null, body, bodyLen));
        Assert.assertFalse(new File(tempDocBase, "evil.jsp").exists());

        Assert.assertEquals(HttpServletResponse.SC_CONFLICT,
                put("/dir/evil.jsp/", null, body, bodyLen));
        Assert.assertFalse(new File(new File(tempDocBase, "dir"), "evil.jsp").exists());
    }


    private void startTomcat() throws Exception {
        File dir = new File(tempDocBase, "dir");
        Assert.assertTrue(dir.mkdirs() || dir.isDirectory());

        // Configure a web app with a read/write default servlet
        Tomcat tomcat = getTomcatInstance();
        ctxt = tomcat.addContext("", tempDocBase.getAbsolutePath());

        Wrapper w = Tomcat.addServlet(ctxt, "default",
                DefaultServlet.class.getName());
        w.addInitParameter("readonly", "false");
        ctxt.addServletMappingDecoded("/", "default");

        tomcat.start();

        // Disable caching
        ctxt.getResources().setCachingAllowed(false);
    }


    private File getContextTempDir() {
        File tempDir = (File) ctxt.getServletContext().getAttribute(
                ServletContext.TEMPDIR);
        Assert.assertNotNull(tempDir);
        Assert.assertTrue(tempDir.isDirectory());
        return tempDir;
    }


    private static Set<String> listTempDir(File tempDir) {
        String[] names = tempDir.list();
        Assert.assertNotNull(names);
        return new HashSet<>(Arrays.asList(names));
    }


    private int put(String path, String contentRange, String body,
            String contentLength) throws Exception {
        PutClient putClient = new PutClient(getPort());
        putClient.setRequest(new String[] {
                "PUT " + path + " HTTP/1.1" + SimpleHttpClient.CRLF +
                "Host: localhost:" + getPort() + SimpleHttpClient.CRLF +
                (contentRange == null ? "" :
                        "Content-Range: " + contentRange +
                        SimpleHttpClient.CRLF) +
                "Content-Length: " + contentLength + SimpleHttpClient.CRLF +
                "Connection: close" + SimpleHttpClient.CRLF +
                SimpleHttpClient.CRLF +
                body
        });
        putClient.connect();
        putClient.processRequest(false);
        putClient.disconnect();
        String responseLine = putClient.getResponseLine();
        Assert.assertNotNull(responseLine);
        // Return the status code from the response line
        return Integer.parseInt(responseLine.substring(9, 12));
    }


    private String get(String path) throws Exception {
        ByteChunk responseBody = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + path, responseBody,
                null);
        Assert.assertEquals(HttpServletResponse.SC_OK, rc);
        return new String(responseBody.getBytes(), responseBody.getStart(),
                responseBody.getLength(), StandardCharsets.ISO_8859_1);
    }


    private static class PutClient extends SimpleHttpClient {

        public PutClient(int port) {
            setPort(port);
        }

        @Override
        public boolean isResponseBodyOK() {
            return false;
        }
    }
}
