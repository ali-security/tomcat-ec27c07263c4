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
package org.apache.catalina.ssi;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.util.Collection;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;

import org.junit.Assert;
import org.junit.Test;

/**
 * The output of the SSI printenv command includes values (such as the query
 * string or request headers) that are under the control of the client. Those
 * values must be encoded to prevent XSS.
 */
public class TestSSIPrintenv {

    private static final String XSS = "<script>alert('xss')</script>";


    @Test
    public void testPrintenvEncodesVariableValues() {
        TesterSSIExternalResolver resolver = new TesterSSIExternalResolver();
        SSIMediator mediator = new SSIMediator(resolver, 0);
        resolver.setVariableValue("QUERY_STRING_UNESCAPED", XSS);

        String result = printenv(mediator);

        Assert.assertFalse(result, result.contains("<script>"));
        // The "entity" encoding uses RequestUtil.filter() which escapes
        // '<', '>', '&' and '"'
        Assert.assertTrue(result, result.contains(
                "QUERY_STRING_UNESCAPED=&lt;script&gt;alert('xss')&lt;/script&gt;\n"));
    }


    @Test
    public void testPrintenvPlainValueUnchanged() {
        TesterSSIExternalResolver resolver = new TesterSSIExternalResolver();
        SSIMediator mediator = new SSIMediator(resolver, 0);
        resolver.setVariableValue("SERVER_NAME", "localhost");

        String result = printenv(mediator);

        Assert.assertTrue(result, result.contains("SERVER_NAME=localhost\n"));
    }


    private static String printenv(SSIMediator mediator) {
        StringWriter sw = new StringWriter();
        PrintWriter pw = new PrintWriter(sw);
        SSIPrintenv printenv = new SSIPrintenv();
        printenv.process(mediator, "printenv", new String[0], new String[0], pw);
        pw.flush();
        return sw.toString();
    }


    private static class TesterSSIExternalResolver implements SSIExternalResolver {

        private final Map<String,String> variables = new HashMap<>();

        @Override
        public void addVariableNames(Collection<String> variableNames) {
            variableNames.addAll(variables.keySet());
        }

        @Override
        public String getVariableValue(String name) {
            return variables.get(name);
        }

        @Override
        public void setVariableValue(String name, String value) {
            if (value == null) {
                variables.remove(name);
            } else {
                variables.put(name, value);
            }
        }

        @Override
        public Date getCurrentDate() {
            return new Date();
        }

        @Override
        public long getFileSize(String path, boolean virtual) throws IOException {
            return -1;
        }

        @Override
        public long getFileLastModified(String path, boolean virtual) throws IOException {
            return 0;
        }

        @Override
        public String getFileText(String path, boolean virtual) throws IOException {
            return null;
        }

        @Override
        public void log(String message, Throwable throwable) {
            // NO-OP
        }
    }
}
