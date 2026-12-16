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

import java.io.IOException;
import java.net.SocketTimeoutException;

import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

public class TestHttp2Timeouts extends Http2TestBase {

    @Override
    @Before
    public void http2Connect() throws Exception {
        super.http2Connect();
    }


    /*
     * Simple request won't fill buffer so timeout will occur in Tomcat internal
     * code during response completion.
     */
    @Test
    public void testClientWithEmptyWindow() throws Exception {
        sendSettings(0, false, new SettingValue(Setting.INITIAL_WINDOW_SIZE.getId(), 0));
        sendSimpleGetRequest(3);

        // Settings
        parser.readFrame(true);
        // Headers
        parser.readFrame(true);

        output.clearTrace();

        parser.readFrame(true);
        Assert.assertEquals("3-RST-[11]\n", output.getTrace());
    }


    /*
     * Large request will fill buffer so timeout will occur in application code
     * during response write (when Tomcat commits the response and flushes the
     * buffer as a result of the buffer filling).
     */
    @Test
    public void testClientWithEmptyWindowLargeResponse() throws Exception {
        sendSettings(0, false, new SettingValue(Setting.INITIAL_WINDOW_SIZE.getId(), 0));
        sendLargeGetRequest(3);

        // Settings
        parser.readFrame(true);
        // Headers
        parser.readFrame(true);

        output.clearTrace();

        parser.readFrame(true);
        Assert.assertEquals("3-RST-[11]\n", output.getTrace());
    }


    /*
     * CVE-2019-10072. Large response that exhausts the connection flow control
     * window. The stream window is large enough for the whole response so only
     * the connection window limits the write. The client never sends a
     * WINDOW_UPDATE for the connection so, once the write timeout expires, the
     * server must close the connection rather than leave the thread writing the
     * response waiting indefinitely for a connection window allocation.
     */
    @Test
    public void testClientWithEmptyConnectionWindowLargeResponse() throws Exception {
        sendSettings(0, false, new SettingValue(Setting.INITIAL_WINDOW_SIZE.getId(), 1024 * 1024));
        sendLargeGetRequest(3);

        boolean closed = false;
        long start = System.nanoTime();
        try {
            // Read frames until the connection is closed by the server or the
            // client socket timeout (30s) expires
            while (true) {
                parser.readFrame(true);
            }
        } catch (SocketTimeoutException ste) {
            // Connection left open with the server waiting for an allocation
        } catch (IOException ioe) {
            // Connection closed by the server
            closed = true;
        }
        long durationMillis = (System.nanoTime() - start) / 1000000;

        String trace = output.getTrace();
        // Some of the response must have been written (until the connection
        // window was exhausted) ...
        Assert.assertTrue(trace, trace.contains("3-HeadersStart"));
        Assert.assertTrue(trace, trace.contains("3-Body-"));
        // ... but not all of it
        Assert.assertFalse(trace, trace.contains("3-EndOfStream"));
        Assert.assertTrue("Connection not closed after " + durationMillis +
                "ms while waiting for a connection window allocation", closed);
    }


    /*
     * Timeout with app reading request body directly.
     */
    @Test
    public void testClientPostsNoBody() throws Exception {
        sendSimplePostRequest(3,  null,  false);

        // Headers
        parser.readFrame(true);
        output.clearTrace();

        parser.readFrame(true);

        Assert.assertEquals("3-RST-[11]\n", output.getTrace());
    }


    /*
     * Timeout with app processing parameters.
     */
    @Test
    public void testClientPostsNoParameters() throws Exception {
        sendParameterPostRequest(3, null, null, 10, false);

        // Headers
        parser.readFrame(true);
        output.clearTrace();

        parser.readFrame(true);

        Assert.assertEquals("3-RST-[11]\n", output.getTrace());
    }
}
