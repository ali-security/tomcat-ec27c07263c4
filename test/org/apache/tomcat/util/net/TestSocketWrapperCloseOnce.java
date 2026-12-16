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
package org.apache.tomcat.util.net;

import java.io.IOException;
import java.lang.reflect.Field;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.AsynchronousSocketChannel;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CountDownLatch;

import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.util.collections.SynchronizedStack;

/**
 * Tests for CVE-2022-25762. Closing a socket wrapper multiple times and/or
 * concurrently (e.g. sending a WebSocket message concurrently with the
 * connection closing) must not place the pooled channel in the cache more
 * than once and a closed socket wrapper must not retain a reference to a
 * channel that may have been re-used for a different connection.
 */
public class TestSocketWrapperCloseOnce {

    private static final int THREAD_COUNT = 8;


    @Test
    public void testNioConcurrentCloseCachesChannelOnce() throws Exception {
        NioEndpoint endpoint = new NioEndpoint();
        SynchronizedStack<NioChannel> cache = new SynchronizedStack<>();
        setField(NioEndpoint.class, endpoint, "nioChannels", cache);
        endpoint.running = true;

        SocketBufferHandler bufHandler = new SocketBufferHandler(1024, 1024, false);
        NioChannel channel = new NioChannel(SocketChannel.open(), bufHandler);
        NioEndpoint.NioSocketWrapper wrapper = new NioEndpoint.NioSocketWrapper(channel, endpoint);
        channel.setSocketWrapper(wrapper);

        closeConcurrently(wrapper);
        // And once more for good measure
        wrapper.close();

        // The channel must be in the cache exactly once
        Assert.assertSame(channel, cache.pop());
        Assert.assertNull("Channel was added to the cache more than once", cache.pop());

        // The closed wrapper must not reference the cached channel or buffers
        Assert.assertTrue(wrapper.isClosed());
        Assert.assertNotSame(channel, wrapper.getSocket());
        Assert.assertNotSame(bufHandler, wrapper.getSocketBufferHandler());
    }


    @Test
    public void testNioClosedWrapperCannotReadFromReusedChannel() throws Exception {
        NioEndpoint endpoint = new NioEndpoint();
        SynchronizedStack<NioChannel> cache = new SynchronizedStack<>();
        setField(NioEndpoint.class, endpoint, "nioChannels", cache);
        endpoint.running = true;

        try (ServerSocketChannel server = ServerSocketChannel.open()) {
            server.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));

            // Connection for user A
            SocketChannel clientA = SocketChannel.open(server.getLocalAddress());
            SocketChannel serverA = server.accept();
            SocketBufferHandler bufHandler = new SocketBufferHandler(1024, 1024, false);
            NioChannel channel = new NioChannel(serverA, bufHandler);
            NioEndpoint.NioSocketWrapper wrapperA = new NioEndpoint.NioSocketWrapper(channel, endpoint);
            channel.setSocketWrapper(wrapperA);

            // Connection A closes (e.g. due to an error writing a WebSocket
            // message) and the channel is returned to the cache.
            wrapperA.close();
            clientA.close();

            // Connection for user B re-uses the cached channel
            NioChannel reused = cache.pop();
            Assert.assertSame(channel, reused);
            SocketChannel clientB = SocketChannel.open(server.getLocalAddress());
            SocketChannel serverB = server.accept();
            reused.setIOChannel(serverB);
            reused.reset();
            NioEndpoint.NioSocketWrapper wrapperB = new NioEndpoint.NioSocketWrapper(reused, endpoint);
            reused.setSocketWrapper(wrapperB);

            // User B sends private data
            clientB.write(ByteBuffer.wrap("USER-B-PRIVATE-DATA".getBytes(StandardCharsets.ISO_8859_1)));

            // Any remaining processing for connection A (e.g. the concurrent
            // WebSocket write) must not be able to read user B's data
            ByteBuffer to = ByteBuffer.allocate(8192);
            try {
                wrapperA.read(false, to);
            } catch (IOException expected) {
                // Expected
            }
            to.flip();
            Assert.assertEquals("Closed socket wrapper read data from another connection",
                    0, to.remaining());

            // Any remaining processing for connection A must not be able to
            // close user B's connection
            wrapperA.close();
            Assert.assertTrue(serverB.isOpen());
            Assert.assertSame(reused, wrapperB.getSocket());
            Assert.assertNull(cache.pop());

            wrapperB.close();
            clientB.close();
        }
    }


    @Test
    public void testNioClosedWrapperCannotWriteToReusedChannel() throws Exception {
        NioEndpoint endpoint = new NioEndpoint();
        SynchronizedStack<NioChannel> cache = new SynchronizedStack<>();
        setField(NioEndpoint.class, endpoint, "nioChannels", cache);
        endpoint.running = true;

        try (ServerSocketChannel server = ServerSocketChannel.open()) {
            server.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));

            // Connection for user A
            SocketChannel clientA = SocketChannel.open(server.getLocalAddress());
            SocketChannel serverA = server.accept();
            SocketBufferHandler bufHandler = new SocketBufferHandler(1024, 1024, false);
            NioChannel channel = new NioChannel(serverA, bufHandler);
            NioEndpoint.NioSocketWrapper wrapperA = new NioEndpoint.NioSocketWrapper(channel, endpoint);
            channel.setSocketWrapper(wrapperA);

            // Connection A closes and the endpoint re-uses the NioChannel for
            // a new connection for user B
            wrapperA.close();
            clientA.close();
            SocketChannel clientB = SocketChannel.open(server.getLocalAddress());
            SocketChannel serverB = server.accept();
            channel.setIOChannel(serverB);
            channel.reset();
            NioEndpoint.NioSocketWrapper wrapperB = new NioEndpoint.NioSocketWrapper(channel, endpoint);
            channel.setSocketWrapper(wrapperB);

            // A write for connection A that is concurrent with the close (e.g.
            // a WebSocket message) must not be sent to user B
            byte[] secret = "USER-A-PRIVATE-DATA".getBytes(StandardCharsets.ISO_8859_1);
            try {
                wrapperA.write(false, secret, 0, secret.length);
                wrapperA.flush(false);
            } catch (IOException expected) {
                // Expected
            }

            // Give any (incorrectly) written data time to arrive
            Thread.sleep(200);
            clientB.configureBlocking(false);
            ByteBuffer received = ByteBuffer.allocate(8192);
            int read = clientB.read(received);
            Assert.assertTrue("Closed socket wrapper wrote data to another connection",
                    read <= 0);

            // The channel was returned to the cache exactly once
            Assert.assertSame(channel, cache.pop());
            Assert.assertNull(cache.pop());

            wrapperB.close();
            clientB.close();
        }
    }


    @Test
    public void testNio2ConcurrentCloseCachesChannelOnce() throws Exception {
        Nio2Endpoint endpoint = new Nio2Endpoint();
        SynchronizedStack<Nio2Channel> cache = new SynchronizedStack<>();
        setField(Nio2Endpoint.class, endpoint, "nioChannels", cache);
        endpoint.running = true;

        SocketBufferHandler bufHandler = new SocketBufferHandler(1024, 1024, false);
        Nio2Channel channel = new Nio2Channel(bufHandler);
        Nio2Endpoint.Nio2SocketWrapper wrapper = new Nio2Endpoint.Nio2SocketWrapper(channel, endpoint);
        channel.reset(AsynchronousSocketChannel.open(), wrapper);

        closeConcurrently(wrapper);
        // And via the endpoint as the SocketProcessor does
        endpoint.closeSocket(wrapper);
        wrapper.close();

        // The channel must be in the cache exactly once
        Assert.assertSame(channel, cache.pop());
        Assert.assertNull("Channel was added to the cache more than once", cache.pop());

        // The closed wrapper must not reference the cached channel or buffers
        Assert.assertTrue(wrapper.isClosed());
        Assert.assertNotSame(channel, wrapper.getSocket());
        Assert.assertNotSame(bufHandler, wrapper.getSocketBufferHandler());
    }


    private static void closeConcurrently(final SocketWrapperBase<?> wrapper) throws Exception {
        final CountDownLatch start = new CountDownLatch(1);
        Thread[] threads = new Thread[THREAD_COUNT];
        for (int i = 0; i < THREAD_COUNT; i++) {
            threads[i] = new Thread() {
                @Override
                public void run() {
                    try {
                        start.await();
                        wrapper.close();
                    } catch (Exception e) {
                        // Ignore
                    }
                }
            };
            threads[i].start();
        }
        start.countDown();
        for (Thread thread : threads) {
            thread.join();
        }
    }


    private static void setField(Class<?> clazz, Object target, String name, Object value)
            throws Exception {
        Field field = clazz.getDeclaredField(name);
        field.setAccessible(true);
        field.set(target, value);
    }
}
