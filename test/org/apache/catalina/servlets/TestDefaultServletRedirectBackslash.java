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
import java.io.IOException;

import javax.servlet.Filter;
import javax.servlet.FilterChain;
import javax.servlet.FilterConfig;
import javax.servlet.ServletException;
import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletRequestWrapper;

import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.Wrapper;
import org.apache.catalina.startup.SimpleHttpClient;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.descriptor.web.FilterDef;
import org.apache.tomcat.util.descriptor.web.FilterMap;

public class TestDefaultServletRedirectBackslash extends TomcatBaseTest {

    /*
     * Needs to be set before CoyoteAdapter is loaded so it applies to the entire test class.
     */
    @BeforeClass
    public static void allowBackslash() {
        System.setProperty("org.apache.catalina.connector.CoyoteAdapter.ALLOW_BACKSLASH", "true");
    }


    @Test
    public void testRedirectBackslashNotProtocolRelative() throws Exception {
        doTestRedirectNotProtocolRelative("//%5Cjsp");
    }


    @Test
    public void testRedirectSlashesNotProtocolRelative() throws Exception {
        doTestRedirectNotProtocolRelative("//jsp");
    }


    private void doTestRedirectNotProtocolRelative(String uri) throws Exception {
        Tomcat tomcat = getTomcatInstance();

        File appDir = new File("test/webapp");
        Context ctx = tomcat.addContext("", appDir.getAbsolutePath());
        Wrapper defaultServlet = Tomcat.addServlet(ctx, "default", new DefaultServlet());
        defaultServlet.addMapping("/");

        /*
         * The HTTP/1.1 parser in this version always rejects a raw backslash in the request line but other
         * connectors (e.g. AJP, HTTP/2) may deliver one in the request URI. Simulate that by exposing the
         * percent-encoded backslash used on the wire as a raw backslash in the request URI.
         */
        FilterDef filterDef = new FilterDef();
        filterDef.setFilterName("rawBackslash");
        filterDef.setFilter(new RawBackslashFilter());
        ctx.addFilterDef(filterDef);
        FilterMap filterMap = new FilterMap();
        filterMap.setFilterName("rawBackslash");
        filterMap.addURLPattern("/*");
        ctx.addFilterMap(filterMap);

        tomcat.start();

        RedirectClient client = new RedirectClient(getPort());
        String request = "GET " + uri + " HTTP/1.1" + SimpleHttpClient.CRLF + "Host: localhost:" + getPort() +
                SimpleHttpClient.CRLF + "Connection: close" + SimpleHttpClient.CRLF + SimpleHttpClient.CRLF;
        client.setRequest(new String[] { request });
        client.connect();
        client.processRequest(false);

        Assert.assertEquals("302", client.getResponseLine().split(" ")[1]);
        Assert.assertTrue(client.getResponseHeaders().toString(),
                client.getResponseHeaders().contains("Location: /jsp/"));
    }


    private static class RedirectClient extends SimpleHttpClient {

        RedirectClient(int port) {
            setPort(port);
        }

        @Override
        public boolean isResponseBodyOK() {
            return true;
        }
    }


    private static class RawBackslashFilter implements Filter {

        @Override
        public void init(FilterConfig filterConfig) throws ServletException {
            // NO-OP
        }

        @Override
        public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
                throws IOException, ServletException {
            chain.doFilter(new HttpServletRequestWrapper((HttpServletRequest) request) {
                @Override
                public String getRequestURI() {
                    return super.getRequestURI().replace("%5C", "\\");
                }
            }, response);
        }

        @Override
        public void destroy() {
            // NO-OP
        }
    }
}
