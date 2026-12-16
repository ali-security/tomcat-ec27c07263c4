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
package org.apache.coyote.http11;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.Deque;

import org.junit.Assert;
import org.junit.Test;

import org.apache.coyote.Request;
import org.apache.tomcat.util.net.ApplicationBufferHandler;
import org.apache.tomcat.util.net.NioChannel;
import org.apache.tomcat.util.net.NioEndpoint;
import org.apache.tomcat.util.net.SSLSupport;
import org.apache.tomcat.util.net.SendfileDataBase;
import org.apache.tomcat.util.net.SendfileState;
import org.apache.tomcat.util.net.SocketBufferHandler;
import org.apache.tomcat.util.net.SocketWrapperBase;

/**
 * Tests for CVE-2024-21733. An I/O error while reading the request body must
 * not leave the input buffer in a state where data from a previous request on
 * the same connection can be read as if it were part of the current request.
 */
public class TestHttp11InputBufferReadError {

    private static final String SECRET = "SECRET-DATA-THAT-BELONGS-TO-REQUEST-ONE";

    private static final String REQUEST_ONE =
            "POST /one HTTP/1.1\r\n" +
            "Host: localhost\r\n" +
            "Content-Length: " + SECRET.length() + "\r\n" +
            "\r\n" +
            SECRET;

    // Shorter than the first request so the end of the first request (the
    // body) remains in the input buffer beyond the end of this request.
    private static final String REQUEST_TWO =
            "POST /two HTTP/1.1\r\n" +
            "Host: localhost\r\n" +
            "Content-Length: 100\r\n" +
            "\r\n";


    @Test
    public void testReadErrorDoesNotExposePreviousRequestData() throws Exception {
        Request request = new Request();
        Http11InputBuffer inputBuffer = new Http11InputBuffer(request, 8 * 1024, true);

        ScriptedSocketWrapper wrapper = new ScriptedSocketWrapper();
        wrapper.addRead(REQUEST_ONE);
        wrapper.addRead(REQUEST_TWO);
        // Any further reads fail as if the client aborted the connection

        inputBuffer.init(wrapper);

        // First request (including the body) is read in full
        Assert.assertTrue(inputBuffer.parseRequestLine(false));
        Assert.assertTrue(inputBuffer.parseHeaders());
        Assert.assertEquals("/one", request.requestURI().toString());
        BufferHandler handler = new BufferHandler();
        int read = inputBuffer.doRead(handler);
        Assert.assertEquals(SECRET.length(), read);
        Assert.assertEquals(SECRET, handler.getContent());
        inputBuffer.nextRequest();

        // Second request on the same connection
        Assert.assertTrue(inputBuffer.parseRequestLine(true));
        Assert.assertTrue(inputBuffer.parseHeaders());
        Assert.assertEquals("/two", request.requestURI().toString());

        // The client aborts the connection before sending the request body
        try {
            inputBuffer.doRead(new BufferHandler());
            Assert.fail("Expected an IOException");
        } catch (IOException expected) {
            // Expected
        }

        // An application may catch the IOException and try to read again. Any
        // data returned must not contain any of the data from the first
        // request.
        StringBuilder leaked = new StringBuilder();
        for (int i = 0; i < 3; i++) {
            BufferHandler retry = new BufferHandler();
            try {
                int n = inputBuffer.doRead(retry);
                if (n > 0) {
                    leaked.append(retry.getContent());
                }
            } catch (IOException expected) {
                // Expected
            }
        }
        Assert.assertFalse("Data from a previous request was exposed: [" + leaked + "]",
                leaked.toString().contains("BELONGS-TO-REQUEST-ONE"));
        Assert.assertEquals("", leaked.toString());
    }


    private static class BufferHandler implements ApplicationBufferHandler {

        private ByteBuffer buffer;

        @Override
        public void setByteBuffer(ByteBuffer buffer) {
            this.buffer = buffer;
        }

        @Override
        public ByteBuffer getByteBuffer() {
            return buffer;
        }

        @Override
        public void expand(int size) {
            // NO-OP
        }

        public String getContent() {
            if (buffer == null) {
                return "";
            }
            byte[] bytes = new byte[buffer.remaining()];
            buffer.duplicate().get(bytes);
            return new String(bytes, StandardCharsets.ISO_8859_1);
        }
    }


    /*
     * Returns the configured data for successive reads and then fails all
     * subsequent reads with an IOException as if the client had aborted the
     * connection.
     */
    private static class ScriptedSocketWrapper extends SocketWrapperBase<NioChannel> {

        private final Deque<byte[]> reads = new ArrayDeque<>();

        public ScriptedSocketWrapper() {
            super(null, new NioEndpoint());
            socketBufferHandler = new SocketBufferHandler(1024, 1024, false);
        }

        public void addRead(String data) {
            reads.add(data.getBytes(StandardCharsets.ISO_8859_1));
        }

        @Override
        public int read(boolean block, ByteBuffer to) throws IOException {
            byte[] data = reads.poll();
            if (data == null) {
                throw new IOException("Connection reset by peer");
            }
            to.put(data);
            return data.length;
        }

        @Override
        public int read(boolean block, byte[] b, int off, int len) throws IOException {
            throw new IOException("Connection reset by peer");
        }

        @Override
        public boolean isReadyForRead() throws IOException {
            return !reads.isEmpty();
        }

        @Override
        public void setAppReadBufHandler(ApplicationBufferHandler handler) {
            // NO-OP
        }

        @Override
        protected void doClose() {
            // NO-OP
        }

        @Override
        protected void doWrite(boolean block, ByteBuffer from) throws IOException {
            // NO-OP
        }

        @Override
        public void registerReadInterest() {
            // NO-OP
        }

        @Override
        public void registerWriteInterest() {
            // NO-OP
        }

        @Override
        public SendfileDataBase createSendfileData(String filename, long pos, long length) {
            return null;
        }

        @Override
        public SendfileState processSendfile(SendfileDataBase sendfileData) {
            return null;
        }

        @Override
        public void doClientAuth(SSLSupport sslSupport) {
            // NO-OP
        }

        @Override
        public SSLSupport getSslSupport(String clientCertProvider) {
            return null;
        }

        @Override
        protected void populateRemoteHost() {
            // NO-OP
        }

        @Override
        protected void populateRemoteAddr() {
            // NO-OP
        }

        @Override
        protected void populateRemotePort() {
            // NO-OP
        }

        @Override
        protected void populateLocalName() {
            // NO-OP
        }

        @Override
        protected void populateLocalAddr() {
            // NO-OP
        }

        @Override
        protected void populateLocalPort() {
            // NO-OP
        }
    }
}
