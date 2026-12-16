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
package org.apache.tomcat.util.security;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.util.buf.ByteChunk;

public class TestConstantTime {

    private static final String SECRET = "RIGHTSECRET";


    private static ByteChunk toByteChunk(String prefix, String value, String suffix) {
        byte[] prefixBytes = prefix.getBytes(StandardCharsets.ISO_8859_1);
        byte[] valueBytes = value.getBytes(StandardCharsets.ISO_8859_1);
        byte[] suffixBytes = suffix.getBytes(StandardCharsets.ISO_8859_1);
        byte[] buf = new byte[prefixBytes.length + valueBytes.length + suffixBytes.length];
        System.arraycopy(prefixBytes, 0, buf, 0, prefixBytes.length);
        System.arraycopy(valueBytes, 0, buf, prefixBytes.length, valueBytes.length);
        System.arraycopy(suffixBytes, 0, buf, prefixBytes.length + valueBytes.length, suffixBytes.length);
        ByteChunk bc = new ByteChunk();
        bc.setBytes(buf, prefixBytes.length, valueBytes.length);
        return bc;
    }


    private static ByteChunk toByteChunk(String value) {
        return toByteChunk("", value, "");
    }


    @Test
    public void testByteChunkEquals() {
        Assert.assertTrue(ConstantTime.equals(toByteChunk(SECRET), SECRET));
    }


    @Test
    public void testByteChunkNotEquals() {
        Assert.assertFalse(ConstantTime.equals(toByteChunk("WRONGSECRET"), SECRET));
        Assert.assertFalse(ConstantTime.equals(toByteChunk("XIGHTSECRET"), SECRET));
        Assert.assertFalse(ConstantTime.equals(toByteChunk("RIGHTSECREX"), SECRET));
        Assert.assertFalse(ConstantTime.equals(toByteChunk("rightsecret"), SECRET));
    }


    @Test
    public void testByteChunkLengthMismatch() {
        // Prefixes of the secret
        Assert.assertFalse(ConstantTime.equals(toByteChunk(""), SECRET));
        Assert.assertFalse(ConstantTime.equals(toByteChunk("R"), SECRET));
        Assert.assertFalse(ConstantTime.equals(toByteChunk("RIGHTSECRE"), SECRET));
        // Secret plus extra characters
        Assert.assertFalse(ConstantTime.equals(toByteChunk("RIGHTSECRETX"), SECRET));
        Assert.assertFalse(ConstantTime.equals(toByteChunk("RIGHTSECRET\u0000"), SECRET));
        Assert.assertFalse(ConstantTime.equals(toByteChunk("RIGHTSECRETRIGHTSECRET"), SECRET));
        // Extra characters that wrap around to the start of the shorter value
        Assert.assertFalse(ConstantTime.equals(toByteChunk("RIGHTSECRETR"), SECRET));
        Assert.assertFalse(ConstantTime.equals(toByteChunk("RR"), "R"));
    }


    @Test
    public void testByteChunkWithOffset() {
        // Bytes before and after the value within the buffer must be ignored
        Assert.assertTrue(ConstantTime.equals(toByteChunk("XXXX", SECRET, "YYYY"), SECRET));
        Assert.assertTrue(ConstantTime.equals(toByteChunk(SECRET, SECRET, SECRET), SECRET));
        Assert.assertFalse(ConstantTime.equals(toByteChunk(SECRET, "WRONGSECRET", ""), SECRET));
        Assert.assertFalse(ConstantTime.equals(toByteChunk(SECRET, "RIGHTSECRE", "T"), SECRET));
        Assert.assertFalse(ConstantTime.equals(toByteChunk("", "RIGHTSECRE", "T"), SECRET));
    }


    @Test
    public void testByteChunkHighBitBytes() {
        // Bytes are compared as unsigned (ISO-8859-1) values
        Assert.assertTrue(ConstantTime.equals(toByteChunk("\u00e9\u00ff"), "\u00e9\u00ff"));
        Assert.assertFalse(ConstantTime.equals(toByteChunk("\u00e9"), "\uffe9"));
        Assert.assertFalse(ConstantTime.equals(toByteChunk("\u00ff"), "\uffff"));
    }


    @Test
    public void testByteChunkNullAndEmpty() {
        Assert.assertTrue(ConstantTime.equals((ByteChunk) null, null));
        Assert.assertFalse(ConstantTime.equals((ByteChunk) null, SECRET));
        Assert.assertFalse(ConstantTime.equals(toByteChunk(SECRET), null));
        Assert.assertTrue(ConstantTime.equals(toByteChunk(""), ""));
        Assert.assertFalse(ConstantTime.equals(toByteChunk(SECRET), ""));
        // Recycled ByteChunk (e.g. an AJP attribute sent with a null value)
        ByteChunk bc = toByteChunk(SECRET);
        bc.recycle();
        Assert.assertFalse(ConstantTime.equals(bc, SECRET));
    }


    @Test
    public void testStringEquals() {
        Assert.assertTrue(ConstantTime.equals(SECRET, SECRET, false));
        Assert.assertTrue(ConstantTime.equals(SECRET, new String(SECRET), false));
        Assert.assertTrue(ConstantTime.equals(SECRET, "rightsecret", true));
        Assert.assertFalse(ConstantTime.equals(SECRET, "rightsecret", false));
        Assert.assertFalse(ConstantTime.equals(SECRET, "RIGHTSECRE", false));
        Assert.assertFalse(ConstantTime.equals(SECRET, "RIGHTSECRETX", false));
        Assert.assertFalse(ConstantTime.equals(SECRET, null, false));
        Assert.assertFalse(ConstantTime.equals(null, SECRET, false));
        Assert.assertTrue(ConstantTime.equals((String) null, null, false));
        Assert.assertTrue(ConstantTime.equals("", "", false));
        Assert.assertFalse(ConstantTime.equals(SECRET, "", false));
    }


    @Test
    public void testByteArrayEquals() {
        byte[] b1 = SECRET.getBytes(StandardCharsets.ISO_8859_1);
        byte[] b2 = SECRET.getBytes(StandardCharsets.ISO_8859_1);
        Assert.assertTrue(ConstantTime.equals(b1, b2));
        Assert.assertFalse(ConstantTime.equals(b1, "WRONGSECRET".getBytes(StandardCharsets.ISO_8859_1)));
        Assert.assertFalse(ConstantTime.equals(b1, Arrays.copyOf(b1, b1.length - 1)));
    }


    /*
     * A timing attack against the AJP secret relies on a comparison that returns as soon as the first non-matching
     * byte is found, so that the response time reveals how many leading bytes of a guess are correct. Compare a value
     * that differs in the first byte with one that matches completely. A comparison that exits early completes the
     * first-byte mismatch several orders of magnitude faster than the full match, whereas a constant time comparison
     * takes - within a very generous margin - the same time for both.
     */
    @Test
    public void testByteChunkNoEarlyExit() {
        final int len = 1024 * 1024;
        char[] chars = new char[len];
        Arrays.fill(chars, 'a');
        String secret = new String(chars);

        byte[] matchBytes = secret.getBytes(StandardCharsets.ISO_8859_1);
        byte[] firstByteMismatchBytes = secret.getBytes(StandardCharsets.ISO_8859_1);
        firstByteMismatchBytes[0] = 'b';

        ByteChunk match = new ByteChunk();
        match.setBytes(matchBytes, 0, len);
        ByteChunk firstByteMismatch = new ByteChunk();
        firstByteMismatch.setBytes(firstByteMismatchBytes, 0, len);

        // Warm-up so that the JIT compiles the comparison before measuring
        for (int i = 0; i < 20; i++) {
            Assert.assertTrue(ConstantTime.equals(match, secret));
            Assert.assertFalse(ConstantTime.equals(firstByteMismatch, secret));
        }

        long minMatch = Long.MAX_VALUE;
        long minFirstByteMismatch = Long.MAX_VALUE;
        for (int i = 0; i < 30; i++) {
            long start = System.nanoTime();
            boolean result = ConstantTime.equals(match, secret);
            long duration = System.nanoTime() - start;
            Assert.assertTrue(result);
            minMatch = Math.min(minMatch, duration);

            start = System.nanoTime();
            result = ConstantTime.equals(firstByteMismatch, secret);
            duration = System.nanoTime() - start;
            Assert.assertFalse(result);
            minFirstByteMismatch = Math.min(minFirstByteMismatch, duration);
        }

        Assert.assertTrue("First byte mismatch took [" + minFirstByteMismatch + "]ns but full match took [" + minMatch +
                "]ns", minFirstByteMismatch * 20 >= minMatch);
    }
}
