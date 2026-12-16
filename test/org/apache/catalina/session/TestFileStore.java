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
package org.apache.catalina.session;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;

import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.Session;
import org.apache.catalina.startup.ExpandWar;
import org.apache.tomcat.unittest.TesterContext;

public class TestFileStore {

    private File baseDir;
    private StandardManager manager;
    private FileStore fileStore;


    @Before
    public void setUp() throws Exception {
        File tempDir = new File(System.getProperty("java.io.tmpdir"));
        if (!tempDir.isDirectory() && !tempDir.mkdirs()) {
            throw new IOException("Unable to create " + tempDir);
        }
        baseDir = Files.createTempDirectory(tempDir.toPath(), "TestFileStore").toFile();

        manager = new StandardManager();
        Context context = new TesterContext();
        manager.setContext(context);

        fileStore = createStore(new File(baseDir, "store"));
    }


    @After
    public void tearDown() {
        ExpandWar.delete(baseDir);
    }


    @Test
    public void testSaveAndLoad() throws Exception {
        fileStore.save(createSession("valid"));
        Assert.assertTrue(new File(new File(baseDir, "store"), "valid.session").isFile());

        Session session = fileStore.load("valid");
        Assert.assertNotNull(session);
        Assert.assertEquals("valid", session.getIdInternal());
    }


    /*
     * CVE-2020-9484: a session ID that contains a path traversal must not be
     * able to load (deserialize) a file located outside of the storage
     * directory.
     */
    @Test
    public void testLoadPathTraversal() throws Exception {
        File evilDir = new File(baseDir, "evil");
        createStore(evilDir).save(createSession("payload"));
        Assert.assertTrue(new File(evilDir, "payload.session").isFile());

        Assert.assertNull(fileStore.load("../evil/payload"));
    }


    @Test
    public void testRemovePathTraversal() throws Exception {
        File evilDir = new File(baseDir, "evil");
        createStore(evilDir).save(createSession("victim"));
        File victim = new File(evilDir, "victim.session");
        Assert.assertTrue(victim.isFile());

        fileStore.remove("../evil/victim");

        Assert.assertTrue(victim.isFile());
    }


    @Test
    public void testSavePathTraversal() throws Exception {
        File evilDir = new File(baseDir, "evil");
        Assert.assertTrue(evilDir.mkdirs());

        fileStore.save(createSession("../evil/written"));

        Assert.assertFalse(new File(evilDir, "written.session").exists());
    }


    /*
     * CVE-2021-25329: the path traversal check must not be bypassed by a
     * directory whose name starts with the name of the storage directory
     * (e.g. "store-evil" for a storage directory "store").
     */
    @Test
    public void testLoadSiblingPrefixPathTraversal() throws Exception {
        File evilDir = new File(baseDir, "store-evil");
        createStore(evilDir).save(createSession("payload"));
        Assert.assertTrue(new File(evilDir, "payload.session").isFile());

        Assert.assertNull(fileStore.load("../store-evil/payload"));
    }


    @Test
    public void testRemoveSiblingPrefixPathTraversal() throws Exception {
        File evilDir = new File(baseDir, "store-evil");
        createStore(evilDir).save(createSession("victim"));
        File victim = new File(evilDir, "victim.session");
        Assert.assertTrue(victim.isFile());

        fileStore.remove("../store-evil/victim");

        Assert.assertTrue(victim.isFile());
    }


    @Test
    public void testSaveSiblingPrefixPathTraversal() throws Exception {
        File evilDir = new File(baseDir, "store-evil");
        Assert.assertTrue(evilDir.mkdirs());

        fileStore.save(createSession("../store-evil/written"));

        Assert.assertFalse(new File(evilDir, "written.session").exists());
    }


    private FileStore createStore(File directory) {
        FileStore store = new FileStore();
        store.setManager(manager);
        store.setDirectory(directory.getAbsolutePath());
        return store;
    }


    private StandardSession createSession(String id) {
        StandardSession session = new StandardSession(manager);
        session.setValid(true);
        session.setCreationTime(System.currentTimeMillis());
        session.setId(id, false);
        return session;
    }
}
