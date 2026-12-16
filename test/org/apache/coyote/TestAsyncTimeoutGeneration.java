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
package org.apache.coyote;

import java.io.IOException;

import org.junit.Assert;
import org.junit.Test;

import org.apache.juli.logging.Log;
import org.apache.juli.logging.LogFactory;
import org.apache.tomcat.util.buf.ByteChunk;
import org.apache.tomcat.util.net.AbstractEndpoint.Handler.SocketState;
import org.apache.tomcat.util.net.SocketWrapperBase;

/**
 * An async timeout is calculated on one thread and dispatched to another. If
 * the async request completes and the processor is re-used for a new async
 * request before the timeout is processed, the stale timeout must not be
 * applied to the new request (otherwise the response may be sent to the wrong
 * client).
 */
public class TestAsyncTimeoutGeneration {

    @Test
    public void testStaleTimeoutIsIgnored() {
        TesterProcessor processor = new TesterProcessor();

        // First async request
        processor.action(ActionCode.ASYNC_START, new TesterAsyncContextCallback());
        Assert.assertTrue(processor.isAsync());

        // Container triggers the async timeout for the first request
        processor.timeoutAsync(-1);
        Assert.assertTrue(processor.checkAsyncTimeoutGeneration());

        // Before the timeout is processed, the first request completes and the
        // processor is re-used for a second async request
        processor.recycle();
        processor.action(ActionCode.ASYNC_START, new TesterAsyncContextCallback());
        Assert.assertTrue(processor.isAsync());

        // The timeout belongs to the first request and must be ignored
        Assert.assertFalse(processor.checkAsyncTimeoutGeneration());

        // A timeout for the second request is valid
        processor.timeoutAsync(-1);
        Assert.assertTrue(processor.checkAsyncTimeoutGeneration());
    }


    private static class TesterAsyncContextCallback implements AsyncContextCallback {

        @Override
        public void fireOnComplete() {
            // NO-OP
        }
    }


    private static class TesterProcessor extends AbstractProcessor {

        private static final Log log = LogFactory.getLog(TesterProcessor.class);

        TesterProcessor() {
            super(null);
        }

        @Override
        protected void prepareResponse() throws IOException {
            // NO-OP
        }

        @Override
        protected void finishResponse() throws IOException {
            // NO-OP
        }

        @Override
        protected void ack() {
            // NO-OP
        }

        @Override
        protected void flush() throws IOException {
            // NO-OP
        }

        @Override
        protected int available(boolean doRead) {
            return 0;
        }

        @Override
        protected void setRequestBody(ByteChunk body) {
            // NO-OP
        }

        @Override
        protected void setSwallowResponse() {
            // NO-OP
        }

        @Override
        protected void disableSwallowRequest() {
            // NO-OP
        }

        @Override
        protected boolean isRequestBodyFullyRead() {
            return true;
        }

        @Override
        protected void registerReadInterest() {
            // NO-OP
        }

        @Override
        protected boolean isReady() {
            return true;
        }

        @Override
        protected boolean flushBufferedWrite() throws IOException {
            return false;
        }

        @Override
        protected SocketState dispatchEndRequest() {
            return SocketState.CLOSED;
        }

        @Override
        protected SocketState service(SocketWrapperBase<?> socketWrapper) throws IOException {
            return SocketState.CLOSED;
        }

        @Override
        protected Log getLog() {
            return log;
        }

        @Override
        public void pause() {
            // NO-OP
        }
    }
}
