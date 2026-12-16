/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */

package org.apache.coyote.http11;

import java.io.IOException;
import java.io.PrintWriter;
import java.util.Enumeration;

import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.connector.Connector;
import org.apache.catalina.startup.SimpleHttpClient;
import org.apache.catalina.startup.TesterServlet;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;

public class TestHttp11InputBuffer extends TomcatBaseTest {

    private static final String CR = "\r";
    private static final String LF = "\n";
    private  static final String CRLF = CR + LF;

    /**
     * Test case for https://bz.apache.org/bugzilla/show_bug.cgi?id=48839
     */
    @Test
    public void testBug48839() {

        Bug48839Client client = new Bug48839Client();

        client.doRequest();
        assertTrue(client.isResponse200());
        assertTrue(client.isResponseBodyOK());
    }


    /**
     * Bug 48839 test client.
     */
    private class Bug48839Client extends SimpleHttpClient {

        private Exception doRequest() {

            Tomcat tomcat = getTomcatInstance();

            Context root = tomcat.addContext("", TEMP_DIR);
            Tomcat.addServlet(root, "Bug48839", new Bug48839Servlet());
            root.addServletMappingDecoded("/test", "Bug48839");

            try {
                tomcat.start();
                setPort(tomcat.getConnector().getLocalPort());

                // Open connection
                connect();

                String[] request = new String[1];
                request[0] =
                    "GET http://localhost:8080/test HTTP/1.1" + CRLF +
                    "X-Bug48839: abcd" + CRLF +
                    "\tefgh" + CRLF +
                    "Connection: close" + CRLF +
                    CRLF;

                setRequest(request);
                processRequest(); // blocks until response has been read

                // Close the connection
                disconnect();
            } catch (Exception e) {
                return e;
            }
            return null;
        }

        @Override
        public boolean isResponseBodyOK() {
            if (getResponseBody() == null) {
                return false;
            }
            if (!getResponseBody().contains("abcd\tefgh")) {
                return false;
            }
            return true;
        }

    }

    private static class Bug48839Servlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        /**
         * Only interested in the request headers from a GET request
         */
        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp)
                throws ServletException, IOException {
            // Just echo the header value back as plain text
            resp.setContentType("text/plain");

            PrintWriter out = resp.getWriter();

            Enumeration<String> values = req.getHeaders("X-Bug48839");
            while (values.hasMoreElements()) {
                out.println(values.nextElement());
            }
        }
    }


    @Test
    public void testBug51557NoColon() {

        Bug51557Client client = new Bug51557Client("X-Bug51557NoColon");

        client.doRequest();
        assertTrue(client.isResponse200());
        assertEquals("abcd", client.getResponseBody());
        assertTrue(client.isResponseBodyOK());
    }


    @Test
    public void testBug51557SeparatorsInName() throws Exception {
        char httpSeparators[] = new char[] {
                '\t', ' ', '\"', '(', ')', ',', '/', ':', ';', '<',
                '=', '>', '?', '@', '[', '\\', ']', '{', '}' };

        for (char s : httpSeparators) {
            doTestBug51557CharInName(s);
            tearDown();
            setUp();
        }
    }


    @Test
    public void testBug51557CtlInName() throws Exception {
        for (int i = 0; i < 31; i++) {
            doTestBug51557CharInName((char) i);
            tearDown();
            setUp();
        }
        doTestBug51557CharInName((char) 127);
    }


    @Test
    public void testBug51557CtlInValue() throws Exception {
        for (int i = 0; i < 31; i++) {
            if (i == '\t') {
                // TAB is allowed
                continue;
            }
            if (i == '\n') {
                // LF is the optional line terminator
                continue;
            }
            doTestBug51557InvalidCharInValue((char) i);
            tearDown();
            setUp();
        }
        doTestBug51557InvalidCharInValue((char) 127);
    }


    @Test
    public void testBug51557ObsTextInValue() throws Exception {
        for (int i = 128; i < 255; i++) {
            doTestBug51557ValidCharInValue((char) i);
            tearDown();
            setUp();
        }
    }


    @Test
    public void testBug51557Continuation() {

        Bug51557Client client = new Bug51557Client("X-Bug=51557NoColon",
                "foo" + SimpleHttpClient.CRLF + " bar");

        client.doRequest();
        assertTrue(client.isResponse200());
        assertEquals("abcd", client.getResponseBody());
        assertTrue(client.isResponseBodyOK());
    }


    @Test
    public void testBug51557BoundaryStart() {

        Bug51557Client client = new Bug51557Client("=X-Bug51557",
                "invalid");

        client.doRequest();
        assertTrue(client.isResponse200());
        assertEquals("abcd", client.getResponseBody());
        assertTrue(client.isResponseBodyOK());
    }


    @Test
    public void testBug51557BoundaryEnd() {

        Bug51557Client client = new Bug51557Client("X-Bug51557=",
                "invalid");

        client.doRequest();
        assertTrue(client.isResponse200());
        assertEquals("abcd", client.getResponseBody());
        assertTrue(client.isResponseBodyOK());
    }


    private void doTestBug51557CharInName(char s) {
        Bug51557Client client =
            new Bug51557Client("X-Bug" + s + "51557", "invalid");

        client.doRequest();
        assertTrue(client.isResponse200());
        assertEquals("abcd", client.getResponseBody());
        assertTrue(client.isResponseBodyOK());
    }


    private void doTestBug51557InvalidCharInValue(char s) {
        Bug51557Client client =
            new Bug51557Client("X-Bug51557-Invalid", "invalid" + s + "invalid");

        client.doRequest();
        assertTrue("Testing [" + (int) s + "]", client.isResponse200());
        assertEquals("Testing [" + (int) s + "]", "abcd", client.getResponseBody());
        assertTrue(client.isResponseBodyOK());
    }


    private void doTestBug51557ValidCharInValue(char s) {
        Bug51557Client client =
            new Bug51557Client("X-Bug51557-Valid", "valid" + s + "valid");

        client.doRequest();
        assertTrue("Testing [" + (int) s + "]", client.isResponse200());
        assertEquals("Testing [" + (int) s + "]", "valid" + s + "validabcd", client.getResponseBody());
        assertTrue(client.isResponseBodyOK());
    }


    /**
     * Bug 51557 test client.
     */
    private class Bug51557Client extends SimpleHttpClient {

        private final String headerName;
        private final String headerLine;
        private final boolean rejectIllegalHeader;

        public Bug51557Client(String headerName) {
            this.headerName = headerName;
            this.headerLine = headerName;
            this.rejectIllegalHeader = false;
        }

        public Bug51557Client(String headerName, String headerValue) {
            this(headerName, headerValue, false);
        }

        public Bug51557Client(String headerName, String headerValue,
                boolean rejectIllegalHeader) {
            this.headerName = headerName;
            this.headerLine = headerName + ": " + headerValue;
            this.rejectIllegalHeader = rejectIllegalHeader;
        }

        private Exception doRequest() {

            Tomcat tomcat = getTomcatInstance();

            Context root = tomcat.addContext("", TEMP_DIR);
            Tomcat.addServlet(root, "Bug51557",
                    new Bug51557Servlet(headerName));
            root.addServletMappingDecoded("/test", "Bug51557");

            try {
                Connector connector = tomcat.getConnector();
                assertTrue(connector.setProperty(
                        "rejectIllegalHeader", Boolean.toString(rejectIllegalHeader)));
                tomcat.start();
                setPort(connector.getLocalPort());

                // Open connection
                connect();

                String[] request = new String[1];
                request[0] =
                    "GET http://localhost:8080/test HTTP/1.1" + CRLF +
                    headerLine + CRLF +
                    "X-Bug51557: abcd" + CRLF +
                    "Connection: close" + CRLF +
                    CRLF;

                setRequest(request);
                processRequest(); // blocks until response has been read

                // Close the connection
                disconnect();
            } catch (Exception e) {
                return e;
            }
            return null;
        }

        @Override
        public boolean isResponseBodyOK() {
            if (getResponseBody() == null) {
                return false;
            }
            if (!getResponseBody().contains("abcd")) {
                return false;
            }
            return true;
        }

    }

    private static class Bug51557Servlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        private String invalidHeaderName;

        /**
         * @param invalidHeaderName The header name should be invalid and
         *                          therefore ignored by the header parsing code
         */
        public Bug51557Servlet(String invalidHeaderName) {
            this.invalidHeaderName = invalidHeaderName;
        }

        /**
         * Only interested in the request headers from a GET request
         */
        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp)
                throws ServletException, IOException {
            // Just echo the header value back as plain text
            resp.setContentType("text/plain");

            PrintWriter out = resp.getWriter();

            processHeaders(invalidHeaderName, req, out);
            processHeaders("X-Bug51557", req, out);
        }

        private void processHeaders(String header, HttpServletRequest req,
                PrintWriter out) {
            Enumeration<String> values = req.getHeaders(header);
            while (values.hasMoreElements()) {
                out.println(values.nextElement());
            }
        }
    }


    /**
     * Test case for new lines at the start of a request. RFC2616
     * does not permit any, but Tomcat is tolerant of them if they are present.
     */
    @Test
    public void testNewLines() {

        NewLinesClient client = new NewLinesClient(10);

        client.doRequest();
        assertTrue(client.isResponse200());
        assertTrue(client.isResponseBodyOK());
    }


    /**
     * Test case for new lines at the start of a request. RFC2616
     * does not permit any, but Tomcat is tolerant of them if they are present.
     */
    @Test
    public void testNewLinesExcessive() {

        NewLinesClient client = new NewLinesClient(10000);

        // If the connection is closed fast enough, writing the request will
        // fail and the response won't be read.
        Exception e = client.doRequest();
        if (e == null) {
            assertTrue(client.getResponseLine(), client.isResponse400());
        }
        assertFalse(client.isResponseBodyOK());
    }


    private class NewLinesClient extends SimpleHttpClient {

        private final String newLines;

        private NewLinesClient(int count) {
            StringBuilder sb = new StringBuilder(count * 2);
            for (int i = 0; i < count; i++) {
                sb.append(CRLF);
            }
            newLines = sb.toString();
        }

        private Exception doRequest() {

            Tomcat tomcat = getTomcatInstance();

            Context root = tomcat.addContext("", TEMP_DIR);
            Tomcat.addServlet(root, "test", new TesterServlet());
            root.addServletMappingDecoded("/test", "test");

            try {
                tomcat.start();
                setPort(tomcat.getConnector().getLocalPort());

                // Open connection
                connect();

                String[] request = new String[1];
                request[0] =
                    newLines +
                    "GET http://localhost:8080/test HTTP/1.1" + CRLF +
                    "X-Bug48839: abcd" + CRLF +
                    "\tefgh" + CRLF +
                    "Connection: close" + CRLF +
                    CRLF;

                setRequest(request);
                processRequest(); // blocks until response has been read

                // Close the connection
                disconnect();
            } catch (Exception e) {
                return e;
            }
            return null;
        }

        @Override
        public boolean isResponseBodyOK() {
            if (getResponseBody() == null) {
                return false;
            }
            if (!getResponseBody().contains("OK")) {
                return false;
            }
            return true;
        }

    }


    /**
     * Test case for https://bz.apache.org/bugzilla/show_bug.cgi?id=54947
     */
    @Test
    public void testBug54947() {

        Bug54947Client client = new Bug54947Client();

        client.doRequest();
        assertTrue(client.isResponse200());
        assertTrue(client.isResponseBodyOK());
    }


    /**
     * Bug 54947 test client.
     */
    private class Bug54947Client extends SimpleHttpClient {

        private Exception doRequest() {

            Tomcat tomcat = getTomcatInstance();

            Context root = tomcat.addContext("", TEMP_DIR);
            Tomcat.addServlet(root, "Bug54947", new TesterServlet());
            root.addServletMappingDecoded("/test", "Bug54947");

            try {
                tomcat.start();
                setPort(tomcat.getConnector().getLocalPort());

                // Open connection
                connect();

                String[] request = new String[2];
                request[0] = "GET http://localhost:8080/test HTTP/1.1" + CR;
                request[1] = LF +
                        "Connection: close" + CRLF +
                        CRLF;

                setRequest(request);
                processRequest(); // blocks until response has been read

                // Close the connection
                disconnect();
            } catch (Exception e) {
                return e;
            }
            return null;
        }

        @Override
        public boolean isResponseBodyOK() {
            if (getResponseBody() == null) {
                return false;
            }
            if (!getResponseBody().contains("OK")) {
                return false;
            }
            return true;
        }

    }


    /**
     * Test case for https://bz.apache.org/bugzilla/show_bug.cgi?id=59089
     */
    @Test
    public void testBug59089() {

        Bug59089Client client = new Bug59089Client();

        client.doRequest();
        assertTrue(client.isResponse200());
        assertTrue(client.isResponseBodyOK());
    }


    /**
     * Bug 59089 test client.
     */
    private class Bug59089Client extends SimpleHttpClient {

        private Exception doRequest() {

            // Ensure body is read correctly
            setUseContentLength(true);

            Tomcat tomcat = getTomcatInstance();

            Context root = tomcat.addContext("", TEMP_DIR);
            Tomcat.addServlet(root, "Bug59089", new TesterServlet());
            root.addServletMappingDecoded("/test", "Bug59089");

            try {
                tomcat.start();
                setPort(tomcat.getConnector().getLocalPort());

                // Open connection
                connect();

                String[] request = new String[1];
                request[0] = "GET http://localhost:8080/test HTTP/1.1" + CRLF +
                        "X-Header: Ignore" + CRLF +
                        "X-Header" + (char) 130 + ": Broken" + CRLF + CRLF;

                setRequest(request);
                processRequest(); // blocks until response has been read

                // Close the connection
                disconnect();
            } catch (Exception e) {
                return e;
            }
            return null;
        }

        @Override
        public boolean isResponseBodyOK() {
            if (getResponseBody() == null) {
                return false;
            }
            if (!getResponseBody().contains("OK")) {
                return false;
            }
            return true;
        }
    }


    @Test
    public void testInvalidMethod() {

        String[] request = new String[1];
        request[0] =
            "GET" + (char) 0 + " /test HTTP/1.1" + CRLF +
            "Host: localhost:8080" + CRLF +
            "Connection: close" + CRLF +
            CRLF;

        InvalidClient client = new InvalidClient(request);

        client.doRequest();
        assertTrue(client.getResponseLine(), client.isResponse400());
        assertTrue(client.isResponseBodyOK());
    }


    @Test
    public void testInvalidHttp09() {

        String[] request = new String[1];
        request[0] = "GET /test" + CR + " " + LF;

        InvalidClient client = new InvalidClient(request);

        client.doRequest();
        assertTrue(client.getResponseLine(), client.isResponse400());
        assertTrue(client.isResponseBodyOK());
    }


    @Test
    public void testInvalidEndOfRequestLine01() {

        String[] request = new String[1];
        request[0] =
                "GET /test HTTP/1.1" + CR +
                "Host: localhost:8080" + CRLF +
                "Connection: close" + CRLF +
                CRLF;

        InvalidClient client = new InvalidClient(request);

        client.doRequest();
        assertTrue(client.getResponseLine(), client.isResponse400());
        assertTrue(client.isResponseBodyOK());
    }


    @Test
    public void testInvalidHeader01() {
        assertTrue(getTomcatInstance().getConnector().setProperty("rejectIllegalHeader", "true"));

        String[] request = new String[1];
        request[0] =
                "GET /test HTTP/1.1" + CRLF +
                "Host: localhost:8080" + CRLF +
                CR + "X-Header: xxx" + CRLF +
                "Connection: close" + CRLF +
                CRLF;

        InvalidClient client = new InvalidClient(request);

        client.doRequest();
        assertTrue(client.getResponseLine(), client.isResponse400());
        assertTrue(client.isResponseBodyOK());
    }


    /*
     * A header value that contains a bare CR is invalid. When invalid headers
     * are configured to be rejected the request must be rejected rather than
     * the header simply being ignored.
     */
    @Test
    public void testInvalidHeaderValueBareCRRejected() {
        Bug51557Client client = new Bug51557Client("X-Bug51557Invalid",
                "ab" + CR + "cd", true);

        client.doRequest();
        assertTrue(client.getResponseLine(), client.isResponse400());
    }


    /*
     * A header line that starts with a bare CR is not a valid header. With the
     * default configuration (invalid headers are ignored rather than rejected)
     * it must be ignored rather than having the CR silently dropped and the
     * rest of the line processed as a header.
     */
    @Test
    public void testInvalidHeaderLeadingBareCRIgnored() throws Exception {

        Tomcat tomcat = getTomcatInstance();

        Context root = tomcat.addContext("", TEMP_DIR);
        Tomcat.addServlet(root, "HeaderNames", new HeaderNamesServlet());
        root.addServletMappingDecoded("/test", "HeaderNames");

        tomcat.start();

        HeaderNamesClient client = new HeaderNamesClient();
        client.setPort(getPort());
        client.setRequest(new String[] {
                "GET /test HTTP/1.1" + CRLF +
                "Host: localhost:8080" + CRLF +
                CR + "X-Smuggled: xxx" + CRLF +
                "X-Valid: yyy" + CRLF +
                "Connection: close" + CRLF +
                CRLF });

        client.connect();
        client.processRequest();
        client.disconnect();

        assertTrue(client.getResponseLine(), client.isResponse200());
        assertTrue(client.getResponseBody(), client.isResponseBodyOK());
        assertFalse(client.getResponseBody(), client.getResponseBody().contains("[x-smuggled]"));
        assertTrue(client.getResponseBody(), client.getResponseBody().contains("[x-valid]"));
    }


    @Test
    public void testHttp09HeadersNotParsed() throws Exception {

        Tomcat tomcat = getTomcatInstance();

        Context root = tomcat.addContext("", TEMP_DIR);
        Tomcat.addServlet(root, "HeaderNames", new HeaderNamesServlet());
        root.addServletMappingDecoded("/test", "HeaderNames");

        tomcat.start();

        // An HTTP/0.9 request has no headers. Anything after the request line
        // (here terminated by the permitted bare LF) must not be parsed as
        // headers.
        HeaderNamesClient client = new HeaderNamesClient();
        client.setPort(getPort());
        client.setUseHttp09(true);
        client.setRequest(new String[] {
                "GET /test" + LF +
                "X-Smuggled: xxx" + CRLF +
                CRLF });

        client.connect();
        client.processRequest();
        client.disconnect();

        assertEquals("OK", client.getResponseBody());
    }


    @Test
    public void testHttp09AfterHttp11() throws Exception {

        Tomcat tomcat = getTomcatInstance();

        Context root = tomcat.addContext("", TEMP_DIR);
        Tomcat.addServlet(root, "HeaderNames", new HeaderNamesServlet());
        root.addServletMappingDecoded("/test", "HeaderNames");

        tomcat.start();

        // HTTP/1.1 request first so that the processor (and its input buffer)
        // is recycled and then re-used for the following HTTP/0.9 request
        HeaderNamesClient client = new HeaderNamesClient();
        client.setPort(getPort());
        client.setRequest(new String[] {
                "GET /test HTTP/1.1" + CRLF +
                "Host: localhost:8080" + CRLF +
                "Connection: close" + CRLF +
                CRLF });

        client.connect();
        client.processRequest();
        client.disconnect();

        assertTrue(client.getResponseLine(), client.isResponse200());
        assertTrue(client.isResponseBodyOK());

        // The HTTP/0.9 request must still be recognised as such
        client = new HeaderNamesClient();
        client.setPort(getPort());
        client.setUseHttp09(true);
        client.setRequest(new String[] { "GET /test" + CRLF });

        client.connect();
        client.processRequest();
        client.disconnect();

        assertEquals("OK", client.getResponseBody());
    }


    private static class HeaderNamesClient extends SimpleHttpClient {

        @Override
        public boolean isResponseBodyOK() {
            if (getResponseBody() == null) {
                return false;
            }
            if (!getResponseBody().startsWith("OK")) {
                return false;
            }
            return true;
        }
    }


    /**
     * Writes "OK" followed by the name of every request header received.
     */
    private static class HeaderNamesServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp)
                throws ServletException, IOException {
            resp.setContentType("text/plain");

            PrintWriter out = resp.getWriter();

            out.print("OK");
            Enumeration<String> names = req.getHeaderNames();
            while (names.hasMoreElements()) {
                out.print("[" + names.nextElement() + "]");
            }
        }
    }


    @Test
    public void testInvalidContentLength01() {
        doTestInvalidContentLength("12\u000734");
    }


    /*
     * A bare CR in the content-length value must not be silently dropped
     * (which would result in a content-length of 1234) as a proxy in front of
     * Tomcat may interpret the header differently.
     */
    @Test
    public void testInvalidContentLengthBareCR() {
        doTestInvalidContentLength("12\r34");
    }


    @Test
    public void testInvalidContentLengthDoubleCR() {
        doTestInvalidContentLength("1234\r\r");
    }


    /*
     * The invalid content-length is split across two reads at the bare CR.
     */
    @Test
    public void testInvalidContentLengthBareCRSplit() {
        String[] request = new String[2];
        request[0] =
                "POST /test HTTP/1.1" + SimpleHttpClient.CRLF +
                "Host: localhost:8080" + SimpleHttpClient.CRLF +
                "Content-Length: 12" + SimpleHttpClient.CR;
        request[1] =
                "34" + SimpleHttpClient.CRLF +
                "Connection: close" + SimpleHttpClient.CRLF +
                SimpleHttpClient.CRLF;

        doTestInvalidContentLength(request);
    }


    /*
     * The invalid content-length is split across two reads after the invalid
     * character so the remainder of the line is skipped in a second read.
     */
    @Test
    public void testInvalidContentLengthCtlSplit() {
        String[] request = new String[2];
        request[0] =
                "POST /test HTTP/1.1" + SimpleHttpClient.CRLF +
                "Host: localhost:8080" + SimpleHttpClient.CRLF +
                "Content-Length: 12\u0007";
        request[1] =
                "34" + SimpleHttpClient.CRLF +
                "Connection: close" + SimpleHttpClient.CRLF +
                SimpleHttpClient.CRLF;

        doTestInvalidContentLength(request);
    }


    private void doTestInvalidContentLength(String contentLength) {
        String[] request = new String[1];
        request[0] =
                "POST /test HTTP/1.1" + SimpleHttpClient.CRLF +
                "Host: localhost:8080" + SimpleHttpClient.CRLF +
                "Content-Length: " + contentLength + SimpleHttpClient.CRLF +
                "Connection: close" + SimpleHttpClient.CRLF +
                SimpleHttpClient.CRLF;

        doTestInvalidContentLength(request);
    }


    private void doTestInvalidContentLength(String[] request) {
        InvalidClient client = new InvalidClient(request);

        client.doRequest();
        assertTrue(client.getResponseLine(), client.isResponse400());
        assertTrue(client.isResponseBodyOK());
    }


    /*
     * Headers (other than content-length) with an invalid value are ignored.
     */
    @Test
    public void testInvalidHeaderValueCtl() {
        doTestInvalidHeaderValue("ab\u0007cd");
    }


    @Test
    public void testInvalidHeaderValueBareCR() {
        doTestInvalidHeaderValue("ab\rcd");
    }


    private void doTestInvalidHeaderValue(String headerValue) {
        Bug51557Client client = new Bug51557Client("X-Bug51557Invalid",
                headerValue);

        client.doRequest();
        assertTrue(client.isResponse200());
        assertEquals("abcd", client.getResponseBody());
        assertTrue(client.isResponseBodyOK());
    }


    @Test
    public void testInvalidHttp09Method() {

        String[] request = new String[1];
        request[0] = "POST /test" + SimpleHttpClient.CRLF;

        InvalidClient client = new InvalidClient(request);

        client.doRequest();
        // The rejected request is answered with a status line as no error
        // page body is generated for requests rejected at this stage
        assertTrue(client.getResponseLine(), client.getResponseLine().contains("400"));
        assertTrue(client.isResponseBodyOK());
    }


    @Test
    public void testInvalidHttp09MethodHead() {

        String[] request = new String[1];
        request[0] = "HEAD /test" + SimpleHttpClient.CRLF;

        InvalidClient client = new InvalidClient(request);

        client.doRequest();
        // The rejected request is answered with a status line as no error
        // page body is generated for requests rejected at this stage
        assertTrue(client.getResponseLine(), client.getResponseLine().contains("400"));
        assertTrue(client.isResponseBodyOK());
    }


    @Test
    public void testInvalidHttp09MethodNotServiced() throws Exception {
        Tomcat tomcat = getTomcatInstance();

        Context root = tomcat.addContext("", TEMP_DIR);
        AnyMethodServlet servlet = new AnyMethodServlet();
        Tomcat.addServlet(root, "any", servlet);
        root.addServletMappingDecoded("/any", "any");

        tomcat.start();

        SimpleHttpClient client = new SimpleHttpClient() {
            @Override
            public boolean isResponseBodyOK() {
                return getResponseBody() != null;
            }
        };
        client.setPort(getPort());
        client.setRequest(new String[] { "POST /any" + SimpleHttpClient.CRLF });

        client.connect();
        client.processRequest();
        client.disconnect();

        // The application must not see a non-GET HTTP/0.9 request
        assertTrue(client.getResponseLine(), client.getResponseLine().contains("400"));
        assertFalse(client.getResponseBody(), client.getResponseBody().contains("OK"));
        assertFalse(servlet.invoked);
    }


    private static class AnyMethodServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        private volatile boolean invoked = false;

        @Override
        protected void service(HttpServletRequest req, HttpServletResponse resp)
                throws ServletException, IOException {
            invoked = true;
            resp.setContentType("text/plain");
            PrintWriter out = resp.getWriter();
            out.print("OK");
        }
    }


    /**
     * Invalid request test client.
     */
    private class InvalidClient extends SimpleHttpClient {

        private final String[] request;

        public InvalidClient(String[] request) {
            this.request = request;
        }

        private Exception doRequest() {

            Tomcat tomcat = getTomcatInstance();

            Context root = tomcat.addContext("", TEMP_DIR);
            Tomcat.addServlet(root, "test", new TesterServlet());
            root.addServletMappingDecoded("/test", "test");

            try {
                tomcat.start();
                setPort(tomcat.getConnector().getLocalPort());

                // Open connection
                connect();

                setRequest(request);
                processRequest(); // blocks until response has been read

                // Close the connection
                disconnect();
            } catch (Exception e) {
                return e;
            }
            return null;
        }

        @Override
        public boolean isResponseBodyOK() {
            if (getResponseBody() == null) {
                return false;
            }
            return true;
        }
    }
}
