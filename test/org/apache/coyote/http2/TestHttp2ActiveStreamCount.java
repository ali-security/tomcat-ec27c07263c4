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

import java.nio.ByteBuffer;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.connector.Connector;
import org.apache.coyote.Adapter;
import org.apache.coyote.Request;
import org.apache.coyote.http11.upgrade.InternalHttpUpgradeHandler;
import org.apache.tomcat.util.http.MimeHeaders;

/**
 * Tests for the counting of active (remote) HTTP/2 streams (CVE-2024-34750).
 * <p>
 * A stream must be added to, and removed from, the count of active streams no
 * more than once and must be removed once it is no longer active. The count is
 * used to enforce the maximum number of concurrent streams permitted for a
 * connection. If the count drifts upwards (e.g. streams reset because of
 * excessive headers are never removed from the count) new streams are refused
 * even though there are no active streams. If the count drifts downwards (e.g.
 * a stream is removed from the count more than once) a client is able to open
 * more concurrent streams than the configured limit.
 */
public class TestHttp2ActiveStreamCount extends Http2TestBase {

    private static final AtomicReference<Http2UpgradeHandler> HANDLER = new AtomicReference<>();


    /*
     * A stream that is reset by the client while it is still active must be
     * removed from the count of active streams by the reset. When the response
     * for that stream subsequently completes, the end of stream processing must
     * not remove the same stream from the count a second time.
     */
    @Test
    public void testClientResetRemovesStreamFromActiveCountOnceOnly() throws Exception {
        Http2UpgradeHandler handler = new Http2UpgradeHandler(null, null);

        // Client sends HEADERS with the end of stream flag set
        startHeaders(handler, 3, true);
        handler.receivedEndOfStream(3);
        Stream stream = handler.getStream(3, true);
        // Stream is half closed (remote) so it is still active
        Assert.assertTrue(stream.isActive());
        Assert.assertEquals(1, handler.activeRemoteStreamCount.get());

        // Client resets the stream while the response is still being written
        handler.reset(3, Http2Error.CANCEL.getCode());
        Assert.assertFalse(stream.isActive());
        Assert.assertEquals("Stream reset by the client not removed from the active stream count",
                0, handler.activeRemoteStreamCount.get());

        // The (aborted) response then completes. The stream is not writeable
        // so nothing is written to the (absent) network connection.
        handler.writeBody(stream, ByteBuffer.allocate(0), 0, true);
        Assert.assertEquals("Stream removed from the active stream count more than once",
                0, handler.activeRemoteStreamCount.get());

        // Any further attempts must also be NO-OPs
        handler.receivedEndOfStream(3);
        Assert.assertEquals("Stream removed from the active stream count more than once",
                0, handler.activeRemoteStreamCount.get());
    }


    /*
     * A stream must only be added to the active stream count once no matter how
     * many HEADERS frames (request headers followed by trailer fields) it
     * receives.
     */
    @Test
    public void testTrailerHeadersDoNotAddStreamToActiveCountTwice() throws Exception {
        Http2UpgradeHandler handler = new Http2UpgradeHandler(null, null);

        // Request headers without the end of stream flag
        startHeaders(handler, 3, false);
        Assert.assertEquals(1, handler.activeRemoteStreamCount.get());

        // Trailer fields with the end of stream flag
        startHeaders(handler, 3, true);
        Assert.assertEquals("Stream added to the active stream count more than once",
                1, handler.activeRemoteStreamCount.get());
        handler.receivedEndOfStream(3);
        Stream stream = handler.getStream(3, true);
        Assert.assertTrue(stream.isActive());

        // Client resets the stream. It is no longer active.
        handler.reset(3, Http2Error.CANCEL.getCode());
        Assert.assertFalse(stream.isActive());
        Assert.assertEquals("Unexpected count of active streams",
                0, handler.activeRemoteStreamCount.get());
    }


    /*
     * A stream that is created by a PRIORITY frame (and is therefore idle) must
     * be added to the count of active streams when it is subsequently opened by
     * a HEADERS frame.
     */
    @Test
    public void testStreamCreatedByPriorityFrameAddedToActiveCount() throws Exception {
        Http2UpgradeHandler handler = new Http2UpgradeHandler(null, null);

        // PRIORITY frame creates the stream in the idle state
        handler.reprioritise(3, 0, false, 16);
        Assert.assertFalse(handler.getStream(3, true).isActive());
        Assert.assertEquals(0, handler.activeRemoteStreamCount.get());

        // HEADERS frame opens the stream
        startHeaders(handler, 3, true);
        Assert.assertEquals("Stream created by a PRIORITY frame not added to the active stream count",
                1, handler.activeRemoteStreamCount.get());
        handler.receivedEndOfStream(3);

        // Client resets the stream. It is no longer active.
        handler.reset(3, Http2Error.CANCEL.getCode());
        Assert.assertEquals("Unexpected count of active streams",
                0, handler.activeRemoteStreamCount.get());
    }


    /*
     * A stream that was never added to the active stream count (e.g. a stream
     * created by a PRIORITY frame that never receives a HEADERS frame) must
     * never be removed from it.
     */
    @Test
    public void testStreamNotRemovedFromActiveCountIfNeverAdded() throws Exception {
        Http2UpgradeHandler handler = new Http2UpgradeHandler(null, null);

        handler.reprioritise(3, 0, false, 16);
        Assert.assertFalse(handler.getStream(3, true).isActive());

        handler.receivedEndOfStream(3);
        Assert.assertEquals("Stream removed from the active stream count without being added",
                0, handler.activeRemoteStreamCount.get());
    }


    /*
     * End to end test. A stream that is reset by the server because the
     * request headers exceed the configured limits must not be left in the
     * count of active streams. Note that the stream is only added to that
     * count once the complete header block has been received and validated.
     */
    @Test
    public void testExcessiveHeadersResetReturnsActiveStreamCountToZero() throws Exception {
        Http2Protocol http2Protocol = enableTesterHttp2(200);
        // Ensure the request below exceeds the header count limit
        http2Protocol.setMaxHeaderCount(10);
        Http2UpgradeHandler handler = startAndConnect(200);

        // Too many headers. The server resets the stream.
        sendGetRequestWithCustomHeaders(3, 20, 32);

        parser.readFrame(true);
        Assert.assertEquals("3-RST-[" + Http2Error.ENHANCE_YOUR_CALM.getCode() + "]\n",
                output.getTrace());
        output.clearTrace();

        awaitActiveStreamCount(handler, 0);

        // The connection must still be usable
        sendSimpleGetRequest(5);
        readSimpleGetResponse();
        Assert.assertEquals(getSimpleResponseTrace(5), output.getTrace());
        output.clearTrace();

        awaitActiveStreamCount(handler, 0);
    }


    /*
     * End to end test of the consequence of streams reset because of excessive
     * headers not being removed from the count of active streams. Each such
     * stream would permanently consume one of the concurrent streams permitted
     * for the connection so, once the limit is reached, every new stream would
     * be refused even though no streams are active.
     */
    @Test
    public void testExcessiveHeadersDoNotExhaustConcurrentStreamLimit() throws Exception {
        Http2Protocol http2Protocol = enableTesterHttp2(1);
        // Ensure the requests below exceed the header count limit
        http2Protocol.setMaxHeaderCount(10);
        Http2UpgradeHandler handler = startAndConnect(1);

        /*
         * Too many headers. The server resets each such stream. Each one is
         * followed by a valid request since the parser only resets a stream for
         * excessive headers once a previous header block (if any) has been
         * completed normally.
         */
        for (int streamId = 3; streamId < 15; streamId += 4) {
            sendGetRequestWithCustomHeaders(streamId, 20, 32);

            parser.readFrame(true);
            Assert.assertEquals(streamId + "-RST-[" + Http2Error.ENHANCE_YOUR_CALM.getCode() + "]\n",
                    output.getTrace());
            output.clearTrace();

            awaitActiveStreamCount(handler, 0);

            // There are no active streams so a new stream must not be refused
            int nextStreamId = streamId + 2;
            sendSimpleGetRequest(nextStreamId);
            parser.readFrame(true);
            Assert.assertFalse("New stream refused when there are no active streams: " +
                    output.getTrace(), output.getTrace().startsWith(nextStreamId + "-RST-"));
            parser.readFrame(true);
            Assert.assertEquals(getSimpleResponseTrace(nextStreamId), output.getTrace());
            output.clearTrace();

            awaitActiveStreamCount(handler, 0);
        }
    }


    /*
     * End to end test. A stream that is reset by the client while the response
     * is still being written must be removed from the count of active streams
     * by the reset. The subsequent completion of the (aborted) response must not
     * remove the same stream from that count a second time.
     */
    @Test
    public void testClientResetWhileActiveReturnsActiveStreamCountToZero() throws Exception {
        enableTesterHttp2(200);
        Http2UpgradeHandler handler = startAndConnect(200);

        // A response that is larger than the connection flow control window so
        // the server is still writing it when the reset arrives.
        sendLargeGetRequest(3);
        // Read the response headers. The stream is now active on the server.
        parser.readFrame(true);
        output.clearTrace();
        awaitActiveStreamCount(handler, 1);

        sendRst(3, Http2Error.CANCEL.getCode());

        // The reset removes the stream from the count of active streams
        awaitActiveStreamCount(handler, 0);

        // Allow the server to finish processing the reset stream. The count
        // must remain at zero rather than dropping below it.
        Thread.sleep(1000);
        Assert.assertEquals("Stream removed from the active stream count more than once",
                0, handler.activeRemoteStreamCount.get());
    }


    /*
     * End to end test. Request trailer fields are sent in a second HEADERS
     * frame on an existing stream. That second HEADERS frame must not add the
     * stream to the count of active streams a second time.
     */
    @Test
    public void testRequestTrailersReturnActiveStreamCountToZero() throws Exception {
        Http2Protocol http2Protocol = enableTesterHttp2(200);
        http2Protocol.setAllowedTrailerHeaders(TRAILER_HEADER_NAME);
        Http2UpgradeHandler handler = startAndConnect(200);

        byte[] headersFrameHeader = new byte[9];
        ByteBuffer headersPayload = ByteBuffer.allocate(128);
        byte[] dataFrameHeader = new byte[9];
        ByteBuffer dataPayload = ByteBuffer.allocate(256);
        byte[] trailerFrameHeader = new byte[9];
        ByteBuffer trailerPayload = ByteBuffer.allocate(256);

        buildPostRequest(headersFrameHeader, headersPayload, false, dataFrameHeader, dataPayload,
                null, trailerFrameHeader, trailerPayload, 3);

        writeFrame(headersFrameHeader, headersPayload);
        writeFrame(dataFrameHeader, dataPayload);
        writeFrame(trailerFrameHeader, trailerPayload);

        readFramesUntil("3-EndOfStream\n");

        awaitActiveStreamCount(handler, 0);
    }


    /*
     * End to end test. A request with trailer fields that exceed the configured
     * limits is reset by the server. The stream must be counted once (not once
     * per HEADERS frame) and must be removed from the count by the reset.
     */
    @Test
    public void testExcessiveRequestTrailersReturnActiveStreamCountToZero() throws Exception {
        Http2Protocol http2Protocol = enableTesterHttp2(200);
        http2Protocol.setAllowedTrailerHeaders(TRAILER_HEADER_NAME);
        http2Protocol.setMaxTrailerCount(0);
        Http2UpgradeHandler handler = startAndConnect(200);

        byte[] headersFrameHeader = new byte[9];
        ByteBuffer headersPayload = ByteBuffer.allocate(128);
        byte[] dataFrameHeader = new byte[9];
        ByteBuffer dataPayload = ByteBuffer.allocate(256);
        byte[] trailerFrameHeader = new byte[9];
        ByteBuffer trailerPayload = ByteBuffer.allocate(256);

        buildPostRequest(headersFrameHeader, headersPayload, false, dataFrameHeader, dataPayload,
                null, trailerFrameHeader, trailerPayload, 3);

        writeFrame(headersFrameHeader, headersPayload);
        writeFrame(dataFrameHeader, dataPayload);
        writeFrame(trailerFrameHeader, trailerPayload);

        readFramesUntil("3-RST-[" + Http2Error.ENHANCE_YOUR_CALM.getCode() + "]\n");

        awaitActiveStreamCount(handler, 0);
    }


    /*
     * End to end test. A stream that is refused because it would exceed the
     * maximum number of concurrent streams is removed from the count of active
     * streams when it is refused. If the client then sends the end of stream
     * for the refused stream, that must not remove the stream from the count a
     * second time. If it did, the client would be able to open more concurrent
     * streams than the configured limit.
     */
    @Test
    public void testRefusedStreamDoesNotBypassConcurrentStreamLimit() throws Exception {
        enableTesterHttp2(1);
        Http2UpgradeHandler handler = startAndConnect(1);

        // Stream 3. The request body is not sent so the stream remains active.
        byte[] headersFrameHeader3 = new byte[9];
        ByteBuffer headersPayload3 = ByteBuffer.allocate(128);
        byte[] dataFrameHeader3 = new byte[9];
        ByteBuffer dataPayload3 = ByteBuffer.allocate(128);
        buildPostRequest(headersFrameHeader3, headersPayload3, false, dataFrameHeader3,
                dataPayload3, null, 3);
        writeFrame(headersFrameHeader3, headersPayload3);
        awaitActiveStreamCount(handler, 1);

        // Stream 5. Exceeds the concurrent stream limit and is refused.
        byte[] headersFrameHeader5 = new byte[9];
        ByteBuffer headersPayload5 = ByteBuffer.allocate(128);
        byte[] dataFrameHeader5 = new byte[9];
        ByteBuffer dataPayload5 = ByteBuffer.allocate(128);
        buildPostRequest(headersFrameHeader5, headersPayload5, false, dataFrameHeader5,
                dataPayload5, null, 5);
        writeFrame(headersFrameHeader5, headersPayload5);

        parser.readFrame(true);
        Assert.assertEquals("5-RST-[" + Http2Error.REFUSED_STREAM.getCode() + "]\n",
                output.getTrace());
        output.clearTrace();

        // The client sends the request body, including the end of stream flag,
        // for the refused stream.
        writeFrame(dataFrameHeader5, dataPayload5);

        // Stream 3 is still active so a new stream must still be refused
        sendSimpleGetRequest(7);
        parser.readFrame(true);
        Assert.assertEquals("Maximum concurrent streams limit bypassed",
                "7-RST-[" + Http2Error.REFUSED_STREAM.getCode() + "]\n", output.getTrace());
        output.clearTrace();
        Assert.assertEquals("Unexpected count of active streams",
                1, handler.activeRemoteStreamCount.get());

        // Complete stream 3
        writeFrame(dataFrameHeader3, dataPayload3);
        readFramesUntil("3-EndOfStream\n");

        awaitActiveStreamCount(handler, 0);
    }


    /*
     * Simulates the receipt of a complete HEADERS block. The stream is added
     * to the count of active streams once the complete header block has been
     * received, as Http2UpgradeHandler.headersEnd() does. headersEnd() itself
     * also dispatches the stream for processing which requires a live
     * connection so the count is updated directly here.
     */
    private static void startHeaders(Http2UpgradeHandler handler, int streamId,
            boolean endOfStream) throws Exception {
        handler.headersStart(streamId, endOfStream);
        handler.getStream(streamId, true).incrementActiveRemoteStreamCount();
    }


    private Http2UpgradeHandler startAndConnect(long maxConcurrentStreams) throws Exception {
        configureAndStartWebApplication();
        openClientConnection();
        doHttpUpgrade();
        sendClientPreface();

        // validateHttp2InitialResponse() - modified to allow for the configured
        // maximum number of concurrent streams
        parser.readFrame(true);
        parser.readFrame(true);
        parser.readFrame(true);
        parser.readFrame(true);
        parser.readFrame(true);

        Assert.assertEquals("0-Settings-[3]-[" + maxConcurrentStreams + "]\n" +
                "0-Settings-End\n" +
                "0-Settings-Ack\n" +
                "0-Ping-[0,0,0,0,0,0,0,1]\n" +
                getSimpleResponseTrace(1)
                , output.getTrace());
        output.clearTrace();

        Http2UpgradeHandler handler = HANDLER.get();
        Assert.assertNotNull("Failed to obtain the connection's upgrade handler", handler);
        // The stream created for the upgrade request has completed
        awaitActiveStreamCount(handler, 0);
        return handler;
    }


    /*
     * Read frames until the expected frame is seen. The number of frames read
     * is bounded so a missing frame triggers a test failure rather than a
     * hang.
     */
    private void readFramesUntil(String expected) throws Exception {
        for (int i = 0; i < 20 && !output.getTrace().contains(expected); i++) {
            parser.readFrame(true);
        }
        Assert.assertTrue(output.getTrace(), output.getTrace().contains(expected));
        output.clearTrace();
    }


    /*
     * The count of active streams is updated by the thread processing the
     * stream which is not the thread running this test so allow a little time
     * for the expected value to be reached.
     */
    private static void awaitActiveStreamCount(Http2UpgradeHandler handler, int expected)
            throws InterruptedException {
        int count = handler.activeRemoteStreamCount.get();
        long endTime = System.currentTimeMillis() + 10000;
        while (count != expected && System.currentTimeMillis() < endTime) {
            Thread.sleep(20);
            count = handler.activeRemoteStreamCount.get();
        }
        Assert.assertEquals("Unexpected count of active streams", expected, count);
    }


    private void sendGetRequestWithCustomHeaders(int streamId, int headerCount, int headerSize)
            throws Exception {
        StringBuilder headerValue = new StringBuilder(headerSize);
        for (int i = 0; i < headerSize; i++) {
            headerValue.append('a');
        }
        String v = headerValue.toString();

        MimeHeaders headers = new MimeHeaders();
        headers.addValue(":method").setString("GET");
        headers.addValue(":scheme").setString("http");
        headers.addValue(":path").setString("/simple");
        headers.addValue(":authority").setString("localhost:" + getPort());
        for (int i = 0; i < headerCount; i++) {
            headers.addValue("x-tomcattest" + i).setString(v);
        }

        ByteBuffer headersPayload = ByteBuffer.allocate(8 * 1024);
        HpackEncoder.State state = hpackEncoder.encode(headers, headersPayload);
        Assert.assertEquals(HpackEncoder.State.COMPLETE, state);
        headersPayload.flip();

        byte[] frameHeader = new byte[9];
        ByteUtil.setThreeBytes(frameHeader, 0, headersPayload.limit());
        frameHeader[3] = FrameType.HEADERS.getIdByte();
        // Flags. end of headers (0x04) and end of stream (0x01)
        frameHeader[4] = 0x05;
        ByteUtil.set31Bits(frameHeader, 5, streamId);

        writeFrame(frameHeader, headersPayload);
    }


    /*
     * As per Http2TestBase.enableHttp2(long) but using an upgrade protocol that
     * exposes the Http2UpgradeHandler created for the connection.
     */
    private Http2Protocol enableTesterHttp2(long maxConcurrentStreams) {
        HANDLER.set(null);
        Connector connector = getTomcatInstance().getConnector();
        Http2Protocol http2Protocol = new TesterHttp2Protocol();
        // Short timeouts for now. May need to increase these for CI systems.
        http2Protocol.setReadTimeout(2000);
        http2Protocol.setKeepAliveTimeout(5000);
        http2Protocol.setWriteTimeout(2000);
        http2Protocol.setMaxConcurrentStreams(maxConcurrentStreams);
        connector.addUpgradeProtocol(http2Protocol);
        return http2Protocol;
    }


    private static class TesterHttp2Protocol extends Http2Protocol {

        @Override
        public InternalHttpUpgradeHandler getInternalUpgradeHandler(Adapter adapter,
                Request coyoteRequest) {
            InternalHttpUpgradeHandler result =
                    super.getInternalUpgradeHandler(adapter, coyoteRequest);
            HANDLER.set((Http2UpgradeHandler) result);
            return result;
        }
    }
}
