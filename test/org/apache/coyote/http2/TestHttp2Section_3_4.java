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

import java.util.Set;

import javax.management.MBeanServer;
import javax.management.ObjectName;

import org.junit.Assert;
import org.junit.Test;

import org.apache.coyote.AbstractProtocol;
import org.apache.tomcat.util.modeler.Registry;

/**
 * Unit tests for Section 3.4 of
 * <a href="https://tools.ietf.org/html/rfc7540">RFC 7540</a>.
 * <br>
 * The order of tests in this class is aligned with the order of the
 * requirements in the RFC.
 */
public class TestHttp2Section_3_4 extends Http2TestBase {

    private static final int CONNECTION_COUNT = 20;


    /*
     * A direct (prior knowledge) h2c connection starts with an HTTP/1.1
     * processor that is replaced by an HTTP/2 processor once the client
     * connection preface is detected. The HTTP/1.1 processor must be released
     * so it can be re-used. If it is not, every direct connection creates (and
     * registers) a new HTTP/1.1 processor that is never released and a client
     * can trigger an OutOfMemoryError simply by opening direct h2c
     * connections.
     */
    @Test
    public void testDirectConnectionReleasesHttp11Processor() throws Exception {
        enableHttp2();
        configureAndStartWebApplication();

        int registeredStart = getRegisteredRequestProcessorCount();

        for (int i = 0; i < CONNECTION_COUNT; i++) {
            openClientConnection();
            // No HTTP upgrade. Start with the client connection preface.
            sendClientPreface();

            // Need to read 3 frames
            // - settings (server settings - must be first)
            // - settings ack (for the settings frame in the client preface)
            // - ping
            parser.readFrame(true);
            parser.readFrame(true);
            parser.readFrame(true);

            Assert.assertEquals("0-Settings-[3]-[200]\n" +
                    "0-Settings-End\n" +
                    "0-Settings-Ack\n" +
                    "0-Ping-[0,0,0,0,0,0,0,1]\n"
                    , output.getTrace());
            output.clearTrace();

            // Close the connection
            os.close();
        }

        int created = getRegisteredRequestProcessorCount() - registeredStart;

        // The first direct connection needs an HTTP/1.1 processor to detect
        // the client connection preface
        Assert.assertTrue("No HTTP/1.1 processor was registered", created > 0);
        // Subsequent direct connections should re-use the released processor
        Assert.assertTrue("[" + created + "] HTTP/1.1 processors were created for [" +
                CONNECTION_COUNT + "] direct h2c connections", created < CONNECTION_COUNT / 2);
    }


    private int getRegisteredRequestProcessorCount() throws Exception {
        AbstractProtocol<?> protocol =
                (AbstractProtocol<?>) getTomcatInstance().getConnector().getProtocolHandler();
        String domain = protocol.getDomain();
        Assert.assertNotNull(domain);
        MBeanServer mbeanServer = Registry.getRegistry(null, null).getMBeanServer();
        Set<ObjectName> names =
                mbeanServer.queryNames(new ObjectName(domain + ":type=RequestProcessor,*"), null);
        return names.size();
    }
}
