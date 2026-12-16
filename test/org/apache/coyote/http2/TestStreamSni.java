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
package org.apache.coyote.http2;

import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.util.net.NioChannel;
import org.apache.tomcat.util.net.NioEndpoint;
import org.apache.tomcat.util.net.SSLHostConfig;

/**
 * Tests that the HTTP/2 <code>:authority</code> pseudo header is matched with
 * the SNI host name used for the TLS handshake.
 *
 * <p>
 * Without that matching a client can complete the TLS handshake against the
 * <code>SSLHostConfig</code> of one virtual host - for example one that does
 * not request a client certificate - and then send HTTP/2 requests for a
 * different virtual host that is protected by a <code>SSLHostConfig</code>
 * that does require one.
 */
public class TestStreamSni {

    private static Http2UpgradeHandler createHandler(String sniHostName, boolean sslEnabled,
            boolean strictSni) {
        NioEndpoint endpoint = new NioEndpoint();
        endpoint.setSSLEnabled(sslEnabled);
        // A default configuration is always present when SSL is in use
        addSslHostConfig(endpoint, endpoint.getDefaultSSLHostConfigName());
        addSslHostConfig(endpoint, "localhost");
        addSslHostConfig(endpoint, "foobar");
        if (!strictSni) {
            Assert.assertTrue(endpoint.setProperty("strictSni", "false"));
        }

        NioEndpoint.NioSocketWrapper socketWrapper =
                new NioEndpoint.NioSocketWrapper(new NioChannel(null, null), endpoint);
        // The SNI host name the client sent in the TLS handshake
        socketWrapper.setSniHostName(sniHostName);

        Http2UpgradeHandler handler = new Http2UpgradeHandler(null, null);
        handler.setSocketWrapper(socketWrapper);
        return handler;
    }


    private static void addSslHostConfig(NioEndpoint endpoint, String hostName) {
        SSLHostConfig sslHostConfig = new SSLHostConfig();
        sslHostConfig.setHostName(hostName);
        endpoint.addSslHostConfig(sslHostConfig);
    }


    private static Stream startRequest(Http2UpgradeHandler handler) throws Exception {
        Stream stream = new Stream(Integer.valueOf(1), handler);
        stream.receivedStartOfHeaders(true);
        stream.emitHeader(":method", "GET");
        stream.emitHeader(":scheme", "https");
        stream.emitHeader(":path", "/");
        return stream;
    }


    private static void assertRejected(Stream stream, String authority) throws Exception {
        stream.emitHeader(":authority", authority);
        try {
            stream.validateHeaders();
            Assert.fail("The :authority [" + authority + "] must not be accepted");
        } catch (StreamException expected) {
            Assert.assertEquals(Http2Error.PROTOCOL_ERROR, expected.getError());
            Assert.assertEquals(1, expected.getStreamId());
        }
    }


    private static void assertAccepted(Stream stream, String authority) throws Exception {
        stream.emitHeader(":authority", authority);
        // Throws if the headers are not valid
        stream.validateHeaders();
        Assert.assertTrue(stream.receivedEndOfHeaders());
    }


    @Test
    public void testSniHostNameExposedByHandler() {
        Http2UpgradeHandler handler = createHandler("localhost", true, true);
        Assert.assertEquals("localhost", handler.getSniHostName());
    }


    /**
     * The vulnerability. The TLS handshake selects the SSLHostConfig for
     * [localhost] but the request then claims to be for the virtual host
     * [foobar] which has a different - potentially more strictly protected -
     * SSLHostConfig. This has to be rejected.
     */
    @Test
    public void testAuthorityDoesNotMatchSniIsRejected() throws Exception {
        assertRejected(startRequest(createHandler("localhost", true, true)), "foobar");
    }


    @Test
    public void testAuthorityWithPortDoesNotMatchSniIsRejected() throws Exception {
        assertRejected(startRequest(createHandler("localhost", true, true)), "foobar:8443");
    }


    /**
     * Virtual hosts are mapped ignoring case so a different case must not be
     * usable to avoid the check.
     */
    @Test
    public void testAuthorityDifferentCaseDoesNotMatchSniIsRejected() throws Exception {
        assertRejected(startRequest(createHandler("localhost", true, true)), "FOOBAR");
        assertRejected(startRequest(createHandler(null, true, true)), "FooBar:8443");
    }


    /**
     * The same bypass, but attempted without sending SNI at all so that the
     * connection uses the default SSLHostConfig.
     */
    @Test
    public void testNoSniAndAuthorityIsNotTheDefaultConfigIsRejected() throws Exception {
        assertRejected(startRequest(createHandler(null, true, true)), "foobar");
    }


    /**
     * A second <code>:authority</code> must not be usable to replace one that
     * passed the check.
     */
    @Test
    public void testSecondAuthorityDoesNotMatchSniIsRejected() throws Exception {
        Stream stream = startRequest(createHandler("localhost", true, true));
        stream.emitHeader(":authority", "localhost");
        assertRejected(stream, "foobar");
    }


    /**
     * Without an authority the request would be mapped to the default virtual
     * host without any check against the SNI host name.
     */
    @Test
    public void testNoAuthorityIsRejected() throws Exception {
        Stream stream = startRequest(createHandler("localhost", true, true));
        stream.validateHeaders();
        try {
            stream.receivedEndOfHeaders();
            Assert.fail("A request without an authority must not be accepted");
        } catch (StreamException expected) {
            Assert.assertEquals(Http2Error.PROTOCOL_ERROR, expected.getError());
            Assert.assertEquals(1, expected.getStreamId());
        }
    }


    @Test
    public void testAuthorityMatchesSniIsAllowed() throws Exception {
        Stream stream = startRequest(createHandler("localhost", true, true));
        assertAccepted(stream, "localhost:8443");
        Assert.assertEquals("localhost", stream.getCoyoteRequest().serverName().toString());
        Assert.assertEquals(8443, stream.getCoyoteRequest().getServerPort());

        // Host names are not case sensitive
        stream = startRequest(createHandler("localhost", true, true));
        assertAccepted(stream, "LocalHost");
        Assert.assertEquals("LocalHost", stream.getCoyoteRequest().serverName().toString());
    }


    @Test
    public void testSameSslHostConfigIsAllowed() throws Exception {
        // Neither name has a dedicated configuration so both use the default
        Stream stream = startRequest(createHandler("unknown1", true, true));
        assertAccepted(stream, "unknown2");
        Assert.assertEquals("unknown2", stream.getCoyoteRequest().serverName().toString());
    }


    @Test
    public void testStrictSniDisabled() throws Exception {
        // The check is opt-out for users that relied on the old behaviour
        Stream stream = startRequest(createHandler("localhost", true, false));
        assertAccepted(stream, "foobar");
        Assert.assertEquals("foobar", stream.getCoyoteRequest().serverName().toString());
    }


    @Test
    public void testNotSslEnabled() throws Exception {
        // Nothing to check on a plain text (h2c) connection
        Stream stream = startRequest(createHandler(null, false, true));
        assertAccepted(stream, "foobar");
        Assert.assertEquals("foobar", stream.getCoyoteRequest().serverName().toString());
    }
}
