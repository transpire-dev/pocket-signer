// Copyright 2027 Pocket Signer contributors
// SPDX-License-Identifier: Apache-2.0

package dev.transpire.pocketsigner;

import android.content.Context;

import java.nio.charset.StandardCharsets;

import org.json.JSONArray;
import org.json.JSONObject;

/** Thin Java wrapper over the shared Pocket Signer C ABI. Run on a worker thread. */
final class Core {
    static {
        System.loadLibrary("pocketsigner");
        System.loadLibrary("pocketsigner_jni");
    }

    private static boolean initialized;
    private static Context appContext;
    private static native byte[] nativeCall(int op, byte[] a, byte[] b, byte[] c);

    private static String call(int op, String a, String b, String c) throws Exception {
        byte[] response = nativeCall(op, a.getBytes(StandardCharsets.UTF_8),
                b.getBytes(StandardCharsets.UTF_8), c.getBytes(StandardCharsets.UTF_8));
        if (response == null || response.length == 0) throw new IllegalStateException("Empty native response");
        String body = new String(response, 1, response.length - 1, StandardCharsets.UTF_8);
        if (response[0] != 0) throw new IllegalStateException(body);
        return body;
    }

    static synchronized void init(Context context, String path) throws Exception {
        appContext = context.getApplicationContext();
        if (!initialized) {
            call(1, path, "", "");
            initialized = true;
        }
    }

    // Every RPC creates a fresh tailcat client. Supply the current Android
    // network before it initializes netmon; local-only operations stay offline.
    private static String networkCall(int op, String a, String b, String c) throws Exception {
        call(13, NetworkState.snapshot(appContext), "", "");
        return call(op, a, b, c);
    }

    static JSONObject register(String id, String principal, String sec1) throws Exception {
        return new JSONObject(call(2, id, principal, sec1));
    }

    static JSONArray keys() throws Exception { return new JSONArray(call(3, "", "", "")); }
    static JSONObject pair(String uri, String name) throws Exception { return new JSONObject(networkCall(4, uri, name, "")); }
    static JSONArray hosts() throws Exception { return new JSONArray(call(5, "", "", "")); }
    static void unpair(String host) throws Exception { call(6, host, "", ""); }
    static void sync(String host) throws Exception { networkCall(7, host, "", ""); }
    static JSONArray poll(String host) throws Exception { return new JSONArray(networkCall(8, host, "", "")); }
    static JSONObject prepare(String host, String req, String principal) throws Exception {
        return new JSONObject(call(9, host, req, principal));
    }
    static void approve(String host, String req, JSONObject decision) throws Exception {
        networkCall(10, host, req, decision.toString());
    }
    static void reject(String host, String req) throws Exception { networkCall(11, host, req, ""); }
    static void delete(String id) throws Exception { call(12, id, "", ""); }

    private Core() {}
}
