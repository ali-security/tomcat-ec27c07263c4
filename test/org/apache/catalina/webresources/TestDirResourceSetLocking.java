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
package org.apache.catalina.webresources;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.attribute.FileAttribute;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

import org.apache.catalina.WebResource;
import org.apache.catalina.WebResourceLockSet.ResourceLock;
import org.apache.catalina.startup.ExpandWar;

/**
 * Tests for CVE-2024-50379. Concurrent reads and writes (e.g. HTTP GET and
 * PUT / DELETE via the Default servlet) of the same resource must not be able
 * to observe a resource part way through a write or a delete. On a case
 * insensitive file system the same resource may be accessed via different
 * case variants of its name so those variants must share the same lock.
 */
public class TestDirResourceSetLocking {

    private static final String PART1 = "<% /* first part of the uploaded file ";
    private static final String PART2 = "second part of the uploaded file */ %>";
    private static final int FULL_LENGTH =
            (PART1 + PART2).getBytes(StandardCharsets.ISO_8859_1).length;

    private File tempDir;
    private DirResourceSet resourceSet;


    @Before
    public void setUp() throws IOException {
        tempDir = Files.createTempDirectory("test", new FileAttribute[0]).toFile();
        TesterWebResourceRoot root = new TesterWebResourceRoot();
        resourceSet = new DirResourceSet(root, "/", tempDir.getAbsolutePath(), "/");
        resourceSet.setReadOnly(false);
    }


    @After
    public void tearDown() {
        ExpandWar.delete(tempDir);
    }


    /*
     * A read (GET) of a resource while a write (PUT) of that resource is in
     * progress must wait until the write completes. If it does not, the read
     * observes a partially written resource.
     */
    @Test
    public void testReadWaitsForInProgressWrite() throws Exception {
        doTestReadWaitsForInProgressWrite("/Test.Jsp", "/Test.Jsp");
    }


    /*
     * As above but the read uses a different case variant of the name than the
     * write. On a case insensitive file system these refer to the same file so
     * the lock must be shared between all case variants of a name.
     */
    @Test
    public void testReadOfCaseVariantWaitsForInProgressWrite() throws Exception {
        doTestReadWaitsForInProgressWrite("/Test.Jsp", "/test.jsp");
    }


    @Test
    public void testReadOfUpperCaseVariantWaitsForInProgressWrite() throws Exception {
        doTestReadWaitsForInProgressWrite("/test.jsp", "/TEST.JSP");
    }


    /*
     * A delete (DELETE) must not run concurrently with a read (GET) of the
     * same resource, including via a case variant of the name.
     */
    @Test
    public void testDeleteWaitsForInProgressRead() throws Exception {
        Assert.assertTrue(resourceSet.write("/Delete.Jsp",
                new ByteArrayInputStream((PART1 + PART2).getBytes(StandardCharsets.ISO_8859_1)),
                false));
        final WebResource resource = resourceSet.getResource("/Delete.Jsp");
        Assert.assertTrue(resource.exists());

        // Simulate a read in progress for a case variant of the resource
        ResourceLock readLock = resourceSet.lockForRead("/delete.JSP");

        final AtomicBoolean deleted = new AtomicBoolean(false);
        Thread deleter = new Thread() {
            @Override
            public void run() {
                deleted.set(resource.delete());
            }
        };
        try {
            deleter.start();
            deleter.join(1000);
            Assert.assertTrue("Delete was not blocked by a concurrent read", deleter.isAlive());
            Assert.assertTrue(new File(tempDir, "Delete.Jsp").exists());
        } finally {
            resourceSet.unlockForRead(readLock);
        }

        deleter.join(10000);
        Assert.assertFalse(deleter.isAlive());
        Assert.assertTrue(deleted.get());
        Assert.assertFalse(new File(tempDir, "Delete.Jsp").exists());

        // Locks must be released so subsequent access does not block
        Assert.assertFalse(resourceSet.getResource("/Delete.Jsp").exists());
    }


    private void doTestReadWaitsForInProgressWrite(final String writePath, final String readPath)
            throws Exception {

        final CountDownLatch writeStarted = new CountDownLatch(1);
        final CountDownLatch releaseWrite = new CountDownLatch(1);
        final InputStream is = new TesterBlockingInputStream(writeStarted, releaseWrite);

        final AtomicBoolean writeResult = new AtomicBoolean(false);
        Thread writer = new Thread() {
            @Override
            public void run() {
                writeResult.set(resourceSet.write(writePath, is, false));
            }
        };

        final AtomicReference<WebResource> readResource = new AtomicReference<>();
        final AtomicReference<Long> readLength = new AtomicReference<>();
        Thread reader = new Thread() {
            @Override
            public void run() {
                WebResource resource = resourceSet.getResource(readPath);
                readResource.set(resource);
                readLength.set(Long.valueOf(resource.getContentLength()));
            }
        };

        try {
            writer.start();
            // Wait until the first part of the file has been written and the
            // write is blocked waiting for the remainder
            Assert.assertTrue(writeStarted.await(10, TimeUnit.SECONDS));
            Assert.assertTrue(new File(tempDir, writePath.substring(1)).exists());

            reader.start();
            reader.join(1000);
            Assert.assertTrue("Read of [" + readPath + "] was not blocked by the in progress write of [" +
                    writePath + "] (read content length [" + readLength.get() + "])",
                    reader.isAlive());
        } finally {
            releaseWrite.countDown();
        }

        writer.join(10000);
        reader.join(10000);
        Assert.assertFalse(writer.isAlive());
        Assert.assertFalse(reader.isAlive());
        Assert.assertTrue(writeResult.get());

        WebResource resource = readResource.get();
        Assert.assertNotNull(resource);
        // On a case sensitive file system a case variant is a different (non
        // existent) resource. Where the resource exists, it must be complete.
        if (resource.exists()) {
            Assert.assertEquals(FULL_LENGTH, readLength.get().longValue());
        } else {
            Assert.assertFalse(readPath.equals(writePath));
        }
    }


    /*
     * Returns the first part of the content, then blocks until released before
     * returning the remainder. This allows the test to perform a read while the
     * write is in progress.
     */
    private static class TesterBlockingInputStream extends InputStream {

        private final byte[] part1 = PART1.getBytes(StandardCharsets.ISO_8859_1);
        private final byte[] part2 = PART2.getBytes(StandardCharsets.ISO_8859_1);
        private final CountDownLatch writeStarted;
        private final CountDownLatch releaseWrite;
        private int pos1 = 0;
        private int pos2 = 0;

        TesterBlockingInputStream(CountDownLatch writeStarted, CountDownLatch releaseWrite) {
            this.writeStarted = writeStarted;
            this.releaseWrite = releaseWrite;
        }

        @Override
        public int read() throws IOException {
            byte[] b = new byte[1];
            int n = read(b, 0, 1);
            if (n == -1) {
                return -1;
            }
            return b[0] & 0xFF;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            if (len == 0) {
                return 0;
            }
            if (pos1 < part1.length) {
                int n = Math.min(len, part1.length - pos1);
                System.arraycopy(part1, pos1, b, off, n);
                pos1 += n;
                return n;
            }
            if (pos2 == 0) {
                // The first part has been returned (and written). Block until
                // the test releases the write.
                writeStarted.countDown();
                try {
                    if (!releaseWrite.await(30, TimeUnit.SECONDS)) {
                        throw new IOException("Timed out waiting for release");
                    }
                } catch (InterruptedException e) {
                    throw new IOException(e);
                }
            }
            if (pos2 < part2.length) {
                int n = Math.min(len, part2.length - pos2);
                System.arraycopy(part2, pos2, b, off, n);
                pos2 += n;
                return n;
            }
            return -1;
        }
    }
}
