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

import org.junit.Assert;
import org.junit.Test;

/**
 * A client that sends a large number of SETTINGS (or PING) frames without
 * making any requests forces the server to do work for frames that are pure
 * overhead. Such frames must add to the overhead count so that the connection
 * is closed with an ENHANCE_YOUR_CALM error.
 */
public class TestHttp2Overhead extends Http2TestBase {

    private static final int FLOOD_FRAME_COUNT = 100;

    private static final byte[] FLOOD_PING_PAYLOAD = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 };
    private static final byte[] FINAL_PING_PAYLOAD = new byte[] { 9, 9, 9, 9, 9, 9, 9, 9 };
    private static final String FINAL_PING_ACK = "0-Ping-Ack-[9,9,9,9,9,9,9,9]";


    @Test
    public void testSettingsFlood() throws Exception {
        http2Connect();

        try {
            for (int i = 0; i < FLOOD_FRAME_COUNT; i++) {
                sendSettings(0, false, new SettingValue(Setting.MAX_CONCURRENT_STREAMS.getId(), 100));
            }
            sendPing(0, false, FINAL_PING_PAYLOAD);
        } catch (IOException ioe) {
            // Expected once the server has closed the connection
        }

        assertConnectionClosedForOverhead();
    }


    @Test
    public void testPingFlood() throws Exception {
        http2Connect();

        try {
            for (int i = 0; i < FLOOD_FRAME_COUNT; i++) {
                sendPing(0, false, FLOOD_PING_PAYLOAD);
            }
            sendPing(0, false, FINAL_PING_PAYLOAD);
        } catch (IOException ioe) {
            // Expected once the server has closed the connection
        }

        assertConnectionClosedForOverhead();
    }


    @Test
    public void testOccasionalSettingsAllowed() throws Exception {
        http2Connect();

        for (int i = 0; i < 3; i++) {
            sendSettings(0, false, new SettingValue(Setting.MAX_CONCURRENT_STREAMS.getId(), 100));
            // Settings ACK
            parser.readFrame(true);
            Assert.assertEquals("0-Settings-Ack\n", output.getTrace());
            output.clearTrace();
        }

        // The connection must still be usable
        sendSimpleGetRequest(3);
        readSimpleGetResponse();
        Assert.assertEquals(getSimpleResponseTrace(3), output.getTrace());
    }


    private void assertConnectionClosedForOverhead() throws Exception {
        boolean closed = false;
        String trace = output.getTrace();
        try {
            // Read until the server closes the connection or responds to the
            // final PING sent after the flood.
            while (!trace.contains("0-Goaway-") && !trace.contains(FINAL_PING_ACK)) {
                parser.readFrame(true);
                trace = output.getTrace();
            }
        } catch (IOException ioe) {
            // The server closed the connection
            closed = true;
            trace = output.getTrace();
        }

        // If the final PING was acknowledged the server continued to process
        // frames after the overhead limit should have been exceeded.
        Assert.assertFalse("Connection was not closed: " + trace, trace.contains(FINAL_PING_ACK));

        if (!closed || trace.contains("0-Goaway-")) {
            String goaway = trace.substring(trace.indexOf("0-Goaway-"));
            Assert.assertTrue(goaway, goaway.matches(
                    "(?s)0-Goaway-\\[\\d+\\]-\\[" + Http2Error.ENHANCE_YOUR_CALM.getCode() + "\\]-\\[.*"));
        }
    }
}
