// Copyright 2027 Pocket Signer contributors
// SPDX-License-Identifier: Apache-2.0

package dev.transpire.pocketsigner;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.os.Build;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.text.InputType;
import android.util.Log;
import android.view.View;
import android.view.WindowInsets;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.security.Signature;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Foreground, pull-based Android 15 certificate signer. All core calls are
 * serialized off the UI thread, including prepare/review/approve. No background
 * signing or automatic approval is possible.
 */
public final class MainActivity extends Activity {
    private static final ExecutorService IO = Executors.newSingleThreadExecutor();
    private static final int STRONG = BiometricManager.Authenticators.BIOMETRIC_STRONG;
    private static final String POLICY_PREFS = "ca_policy";

    private final List<Button> buttons = new ArrayList<>();
    private LinearLayout content;
    private LinearLayout pending;
    private TextView status;
    private SharedPreferences prefs;
    private boolean busy;
    private boolean foreground;
    private CancellationSignal auth;
    private AlertDialog reviewDialog;

    private record Snapshot(JSONObject key, String principal, String level, String problem, JSONArray hosts) {
        boolean ready() { return key != null && problem.isEmpty(); }
    }

    private record Host(String id, String name) {}
    private record Prepared(Host host, String requestId, String keyId, String fingerprint,
                            String principal, String hash, byte[] payload, Instant expiresAt,
                            JSONObject summary) {}
    private record PendingRequest(String id, String detail, boolean allowed) {}

    @FunctionalInterface private interface Work<T> { T run() throws Exception; }
    @FunctionalInterface private interface Done<T> { void accept(T result) throws Exception; }

    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        getWindow().setHideOverlayWindows(true);
        prefs = getSharedPreferences(POLICY_PREFS, MODE_PRIVATE);
        ScrollView scroll = new ScrollView(this);
        content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        scroll.addView(content);
        // Android 15 enforces edge-to-edge for targetSdk 35.
        scroll.setOnApplyWindowInsetsListener((view, insets) -> {
            android.graphics.Insets bars = insets.getInsets(
                    WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout() | WindowInsets.Type.ime());
            content.setPadding(dp(20) + bars.left, dp(16) + bars.top,
                    dp(20) + bars.right, dp(20) + bars.bottom);
            return insets;
        });
        setContentView(scroll);
        scroll.requestApplyInsets();
        header("Pocket Signer", 28);
        status = text("Starting shared Go core…", true);
        run("Opening certificate signer…", () -> {
            // New child directory created by Go with 0700. noBackupFilesDir is
            // also excluded from Android auto-backup and device transfer.
            Core.init(getApplicationContext(), new File(getNoBackupFilesDir(), "pocket-signer").getAbsolutePath());
            return readSnapshot();
        }, state -> render(state, "Ready"));
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    private TextView text(String value, boolean selectable) {
        TextView view = new TextView(this);
        view.setText(value);
        view.setTextSize(15);
        view.setTextIsSelectable(selectable);
        view.setPadding(0, dp(5), 0, dp(5));
        content.addView(view);
        return view;
    }

    private void header(String value, int size) {
        TextView view = text(value, false);
        view.setTextSize(size);
        view.setTypeface(null, android.graphics.Typeface.BOLD);
        view.setPadding(0, dp(16), 0, dp(5));
    }

    private Button button(LinearLayout parent, String label, Runnable action, boolean enabled) {
        Button b = new Button(this);
        b.setText(label);
        b.setAllCaps(false);
        b.setEnabled(enabled && !busy);
        b.setTag(enabled);
        b.setOnClickListener(v -> { if (!busy) action.run(); });
        parent.addView(b);
        buttons.add(b);
        return b;
    }

    private void setBusy(boolean value) {
        busy = value;
        for (Button b : buttons) b.setEnabled(!value && Boolean.TRUE.equals(b.getTag()));
    }

    private boolean alive() { return !isFinishing() && !isDestroyed(); }

    private void message(String value) {
        if (status != null) status.setText(value);
    }

    private static String safe(String value, int max) {
        if (value == null) return "";
        StringBuilder sb = new StringBuilder();
        value.codePoints().limit(max).forEach(cp -> {
            if (!Character.isISOControl(cp) && Character.getType(cp) != Character.FORMAT) sb.appendCodePoint(cp);
            else sb.append(' ');
        });
        return sb.toString();
    }

    private static String failure(Throwable e) {
        String detail = e.getMessage();
        return safe(detail == null ? e.getClass().getSimpleName() : detail, 350);
    }

    private <T> void run(String label, Work<T> work, Done<T> done) {
        setBusy(true);
        message(label);
        IO.execute(() -> {
            try {
                T result = work.run();
                runOnUiThread(() -> {
                    if (!alive()) return;
                    setBusy(false);
                    try { done.accept(result); }
                    catch (Exception e) { message("Error: " + failure(e)); }
                });
            } catch (Exception | LinkageError e) {
                runOnUiThread(() -> {
                    if (!alive()) return;
                    setBusy(false);
                    message("Error: " + failure(e));
                });
            }
        });
    }

    private Snapshot readSnapshot() throws Exception {
        JSONArray keys = Core.keys();
        JSONArray hosts = Core.hosts();
        if (keys.length() == 0) return new Snapshot(null, "", "", "", hosts);
        if (keys.length() != 1) throw new IllegalStateException("Android MVP expects exactly one local CA");
        JSONObject key = keys.getJSONObject(0);
        String id = key.getString("id");
        String principal = prefs.getString(id, "");
        try {
            if (!validPrincipal(principal) || !key.getString("label").equals("Android CA: " + principal)) {
                throw new IllegalStateException("Local CA policy is missing or inconsistent");
            }
            return new Snapshot(key, principal, CaKey.validateMetadata(key), "", hosts);
        } catch (Exception e) {
            return new Snapshot(key, principal, "", failure(e), hosts);
        }
    }

    private static boolean validPrincipal(String principal) {
        return principal != null && principal.matches("[A-Za-z0-9._@-]{1,128}");
    }

    private void render(Snapshot state, String result) throws Exception {
        buttons.clear();
        content.removeAllViews();
        header("Pocket Signer", 28);
        status = text(result, false);
        header("Certificate authority", 21);
        if (state.key() == null) {
            text("Create a non-exportable P-384 key. Each certificate needs a fresh strong biometric approval.", false);
            button(content, "Create CA key", this::createKeyDialog, true);
        } else {
            text("Principal: " + state.principal(), true);
            text(state.ready() ? "Hardware: " + state.level() : "CA unavailable: " + state.problem(), false);
            String fp = state.key().getString("fingerprint");
            text(fp, true);
            if (state.ready()) {
                String publicLine = SshPublicKey.ALGORITHM + " " + state.key().getString("public_key_blob");
                button(content, "Copy CA public key", () -> copy("CA public key", publicLine), true);
                String authLine = "restrict,pty,cert-authority,principals=\"" + state.principal() + "\" " + publicLine;
                button(content, "Copy authorized_keys entry", () -> copy("CA authorized_keys entry", authLine), true);
            }
            String id = state.key().getString("id");
            button(content, "Delete CA key", () -> confirmDelete(id), true);
        }

        header("Paired Linux computers", 21);
        button(content, "Pair computer", this::pairDialog, state.ready());
        if (state.hosts().length() == 0) text("No paired computers.", false);
        for (int i = 0; i < state.hosts().length(); i++) {
            JSONObject obj = state.hosts().getJSONObject(i);
            Host host = new Host(obj.getString("id"), safe(obj.getString("name"), 80));
            TextView name = text(host.name() + " · " + safe(host.id(), 80), true);
            name.setTypeface(null, android.graphics.Typeface.BOLD);
            button(content, "Check certificate requests", () -> poll(host), state.ready());
            button(content, "Sync public keys", () -> sync(host), true);
            button(content, "Unpair", () -> confirmUnpair(host), true);
        }
        pending = new LinearLayout(this);
        pending.setOrientation(LinearLayout.VERTICAL);
        content.addView(pending);
        button(content, "Refresh local state", () -> reload("Refreshed"), true);
    }

    private void reload(String result) {
        run("Loading…", this::readSnapshot, state -> render(state, result));
    }

    private void copy(String label, String value) {
        ClipboardManager clipboard = getSystemService(ClipboardManager.class);
        clipboard.setPrimaryClip(ClipData.newPlainText(label, value));
        Toast.makeText(this, "Copied public information", Toast.LENGTH_SHORT).show();
    }

    private EditText input(String hint, boolean secret) {
        EditText e = new EditText(this);
        e.setHint(hint);
        e.setSingleLine(true);
        e.setSaveEnabled(false);
        e.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        e.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS |
                (secret ? InputType.TYPE_TEXT_VARIATION_PASSWORD : InputType.TYPE_TEXT_VARIATION_NORMAL));
        return e;
    }

    private void createKeyDialog() {
        EditText principal = input("Linux username (certificate principal)", false);
        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle("Create P-384 CA")
                .setMessage("Choose the exact principal this CA may certify. It cannot be changed without replacing the key.")
                .setView(principal).setNegativeButton("Cancel", null)
                .setPositiveButton("Create", null).create();
        dialog.show();
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            String name = principal.getText().toString().trim();
            if (!validPrincipal(name)) {
                principal.setError("Use 1–128 letters, digits, dot, underscore, @ or hyphen");
                return;
            }
            if (getSystemService(BiometricManager.class).canAuthenticate(STRONG) != BiometricManager.BIOMETRIC_SUCCESS) {
                principal.setError("Enroll a strong biometric and set a secure screen lock first");
                return;
            }
            dialog.dismiss();
            run("Generating hardware-backed CA…", () -> {
                if (Core.keys().length() != 0) throw new IllegalStateException("Delete the existing CA first");
                String id = CaKey.newId();
                CaKey.generate(id);
                try {
                    // Persist policy before registering metadata with the Go core.
                    if (!prefs.edit().putString(id, name).commit()) throw new IllegalStateException("Could not save CA policy");
                    String sec1 = Base64.getEncoder().encodeToString(SshPublicKey.sec1(CaKey.publicKey(id)));
                    JSONObject metadata = Core.register(id, name, sec1);
                    CaKey.validateMetadata(metadata);
                    return readSnapshot();
                } catch (Exception e) {
                    // Fail closed on partial creation; no software fallback.
                    try { CaKey.delete(id); } catch (Exception cleanup) { e.addSuppressed(cleanup); }
                    try {
                        JSONArray keys = Core.keys();
                        for (int i = 0; i < keys.length(); i++) {
                            if (id.equals(keys.getJSONObject(i).getString("id"))) Core.delete(id);
                        }
                    } catch (Exception cleanup) { e.addSuppressed(cleanup); }
                    prefs.edit().remove(id).commit();
                    throw e;
                }
            }, state -> render(state, "CA created. Pair your Linux computer next."));
        });
    }

    private void confirmDelete(String id) {
        new AlertDialog.Builder(this).setTitle("Permanently delete CA?")
                .setMessage("This key cannot be recovered. First ensure you have another way to log in. Remove its CA trust from every server and revoke or sync the device on Linux.")
                .setNegativeButton("Keep key", null).setPositiveButton("Delete", (d, w) ->
                    run("Deleting CA…", () -> {
                        CaKey.delete(id); // destroy signing authority first
                        Core.delete(id);
                        prefs.edit().remove(id).commit();
                        return readSnapshot();
                    }, state -> render(state, "CA deleted locally. Sync or revoke on paired hosts and remove server trust.")))
                .show();
    }

    private void pairDialog() {
        EditText uri = input("pocketsigner://pair?…", true);
        AlertDialog dialog = new AlertDialog.Builder(this).setTitle("Pair Linux computer")
                .setMessage("Run pocket-signer pair on a trusted computer. Paste its one-time pairing URI here.")
                .setView(uri).setNegativeButton("Cancel", null).setPositiveButton("Pair", null).create();
        dialog.show();
        dialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        dialog.getWindow().setHideOverlayWindows(true);
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            String value = uri.getText().toString().trim();
            if (!PairingInput.valid(value)) {
                uri.setError("Use a full Pocket Signer pairing URI"); return;
            }
            uri.setText("");
            dialog.dismiss();
            run("Pairing…", () -> {
                if (!readSnapshot().ready()) throw new IllegalStateException("CA is unavailable");
                try { Core.pair(value, "Android " + Build.MODEL); }
                catch (Exception e) {
                    // Only report a fixed, allowlisted diagnosis. Do not log the
                    // raw error, stack trace, URI, token or tailcat address.
                    String reason = PairingInput.diagnostic(e.getMessage());
                    if ((getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0) {
                        Log.w("PocketSigner", "Pairing: " + reason);
                    }
                    throw new IllegalStateException(reason);
                }
                return readSnapshot();
            }, state -> render(state, "Paired. Compare the CA fingerprint on both devices."));
        });
        dialog.setOnDismissListener(d -> uri.setText(""));
    }

    private void confirmUnpair(Host host) {
        new AlertDialog.Builder(this).setTitle("Unpair " + host.name() + "?")
                .setMessage("Removes the local pairing. Also revoke this Android device on the Linux agent.")
                .setNegativeButton("Cancel", null).setPositiveButton("Unpair", (d, w) ->
                        run("Unpairing…", () -> { Core.unpair(host.id()); return readSnapshot(); },
                                state -> render(state, "Unpaired locally. Revoke the device on Linux."))).show();
    }

    private void sync(Host host) {
        run("Syncing public keys…", () -> {
            Snapshot current = readSnapshot();
            if (current.key() != null && !current.ready()) throw new IllegalStateException("Delete the unavailable CA before syncing");
            Core.sync(host.id());
            return readSnapshot();
        }, state -> render(state, "Public keys synchronized with " + host.name()));
    }

    private Prepared prepare(Host host, String id) throws Exception {
        Snapshot current = readSnapshot();
        if (!current.ready()) throw new IllegalStateException("CA is unavailable");
        JSONObject p = Core.prepare(host.id(), id, current.principal());
        JSONObject summary = p.getJSONObject("summary");
        byte[] bytes = Base64.getDecoder().decode(p.getString("to_sign_b64"));
        String hash = summary.getString("payload_sha256");
        if (!id.equals(p.getString("request_id")) ||
                !current.key().getString("id").equals(p.getString("key_id")) ||
                !current.key().getString("fingerprint").equals(p.getString("key_fingerprint")) ||
                !"ssh_certificate".equals(summary.getString("kind")) || summary.getBoolean("high_risk") ||
                !SshPublicKey.hexSHA256(bytes).equals(hash)) {
            throw new IllegalStateException("Request does not match the reviewed local CA and payload");
        }
        Instant expires = Instant.parse(p.getString("expires_at"));
        if (!expires.isAfter(Instant.now())) throw new IllegalStateException("Request expired");
        return new Prepared(host, id, p.getString("key_id"), p.getString("key_fingerprint"),
                current.principal(), hash, bytes, expires, summary);
    }

    private void poll(Host host) {
        run("Checking " + host.name() + "…", () -> {
            if (!readSnapshot().ready()) throw new IllegalStateException("CA is unavailable");
            JSONArray requests = Core.poll(host.id());
            if (requests.length() > 32) throw new IllegalStateException("Too many pending requests; retry after they expire");
            List<PendingRequest> entries = new ArrayList<>();
            for (int i = 0; i < requests.length(); i++) {
                String id = requests.getJSONObject(i).getJSONObject("challenge").getString("request_id");
                try {
                    Prepared p = prepare(host, id);
                    entries.add(new PendingRequest(id, p.summary().getString("title"), true));
                } catch (Exception e) {
                    entries.add(new PendingRequest(id, "Blocked: " + failure(e), false));
                }
            }
            return entries;
        }, entries -> showPending(host, entries));
    }

    private void showPending(Host host, List<PendingRequest> requests) {
        // Remove stale buttons before adding current ones.
        buttons.removeIf(b -> b.getParent() == pending);
        pending.removeAllViews();
        TextView title = new TextView(this);
        title.setTextSize(20);
        title.setTypeface(null, android.graphics.Typeface.BOLD);
        title.setText("Requests from " + host.name());
        pending.addView(title);
        if (requests.isEmpty()) {
            message("No pending requests. Start certificate minting on Linux, then check again.");
            return;
        }
        for (PendingRequest req : requests) {
            TextView line = new TextView(this);
            line.setText(req.detail() + "\nRequest: " + safe(req.id(), 80));
            line.setPadding(0, dp(8), 0, dp(4));
            pending.addView(line);
            button(pending, "Review certificate", () ->
                    run("Verifying certificate…", () -> prepare(host, req.id()), this::review), req.allowed());
            button(pending, "Reject request", () -> reject(host, req.id()), true);
        }
        message(requests.size() + " pending request(s)");
    }

    private void clearPending() {
        buttons.removeIf(b -> b.getParent() == pending);
        if (pending != null) pending.removeAllViews();
    }

    private void reject(Host host, String id) {
        run("Rejecting request…", () -> { Core.reject(host.id(), id); return null; }, unused -> {
            clearPending(); message("Request rejected");
        });
    }

    private void review(Prepared p) throws Exception {
        if (!foreground || !p.expiresAt().isAfter(Instant.now())) {
            message("Request expired or app not in foreground; review again");
            return;
        }
        StringBuilder display = new StringBuilder();
        display.append("Paired computer: ").append(p.host().name()).append("\n")
                .append("Host label is not a verified destination.\n\n")
                .append("CA: ").append(p.fingerprint()).append("\n")
                .append("Request expires: ").append(p.expiresAt()).append("\n\n");
        JSONArray fields = p.summary().getJSONArray("fields");
        for (int i = 0; i < fields.length(); i++) {
            JSONObject field = fields.getJSONObject(i);
            display.append(field.getString("label")).append(": ").append(field.getString("value")).append("\n\n");
        }
        display.append("Payload SHA-256: ").append(p.hash());
        TextView detail = new TextView(this);
        detail.setTextSize(15);
        detail.setText(display.toString());
        detail.setTextIsSelectable(true);
        detail.setPadding(dp(20), dp(12), dp(20), dp(12));
        ScrollView scroll = new ScrollView(this);
        scroll.addView(detail);
        reviewDialog = new AlertDialog.Builder(this).setTitle("Sign SSH user certificate?")
                .setView(scroll).setNeutralButton("Reject", (d, w) -> reject(p.host(), p.requestId()))
                .setNegativeButton("Cancel", null).setPositiveButton("Use biometrics", (d, w) -> authorize(p))
                .create();
        reviewDialog.show();
        reviewDialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        reviewDialog.getWindow().setHideOverlayWindows(true);
    }

    private void authorize(Prepared reviewed) {
        run("Checking biometric authorization…", () -> {
            // Revalidate after review; never replace the approved bytes with different bytes.
            Prepared current = prepare(reviewed.host(), reviewed.requestId());
            if (!reviewed.hash().equals(current.hash()) || !reviewed.keyId().equals(current.keyId()) ||
                    !reviewed.fingerprint().equals(current.fingerprint()) ||
                    !reviewed.expiresAt().isAfter(Instant.now())) {
                throw new IllegalStateException("The request changed or expired; review again");
            }
            return CaKey.newSignature(reviewed.keyId());
        }, signature -> prompt(reviewed, signature));
    }

    private void prompt(Prepared p, Signature signature) {
        if (!alive() || !foreground || !p.expiresAt().isAfter(Instant.now())) {
            message("Request expired or app not in foreground; review again");
            return;
        }
        if (getSystemService(BiometricManager.class).canAuthenticate(STRONG) != BiometricManager.BIOMETRIC_SUCCESS) {
            message("Strong biometric authentication is not available");
            return;
        }
        setBusy(true);
        CancellationSignal signal = new CancellationSignal();
        auth = signal;
        try {
            BiometricPrompt prompt = new BiometricPrompt.Builder(this)
                    .setTitle("Approve SSH certificate")
                    .setSubtitle("Sign only the certificate you just reviewed")
                    .setAllowedAuthenticators(STRONG)
                    .setConfirmationRequired(true)
                    .setNegativeButton("Cancel", getMainExecutor(), (d, w) -> signal.cancel())
                    .build();
            prompt.authenticate(new BiometricPrompt.CryptoObject(signature), signal, getMainExecutor(),
                    new BiometricPrompt.AuthenticationCallback() {
                        @Override public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
                            if (auth != signal || signal.isCanceled() || !alive() || !foreground) return;
                            auth = null;
                            BiometricPrompt.CryptoObject object = result.getCryptoObject();
                            Signature unlocked = object == null ? null : object.getSignature();
                            if (unlocked != signature || !p.expiresAt().isAfter(Instant.now())) {
                                setBusy(false); message("Authorization invalid or expired; review again"); return;
                            }
                            run("Signing and submitting certificate…", () -> {
                                if (!p.expiresAt().isAfter(Instant.now())) throw new IllegalStateException("Request expired");
                                unlocked.update(p.payload()); // SHA384withECDSA hashes the raw certificate once.
                                byte[] der = unlocked.sign();
                                JSONObject decision = new JSONObject()
                                        .put("principal", p.principal())
                                        .put("payload_sha256", p.hash())
                                        .put("ecdsa_der_b64", Base64.getEncoder().encodeToString(der));
                                Core.approve(p.host().id(), p.requestId(), decision);
                                return null;
                            }, unused -> { clearPending(); message("Certificate signed and accepted by Linux agent"); });
                        }

                        @Override public void onAuthenticationError(int code, CharSequence error) {
                            if (auth != signal || !alive()) return;
                            auth = null;
                            setBusy(false);
                            message("No certificate signed: " + safe(error.toString(), 160));
                        }

                        @Override public void onAuthenticationFailed() {
                            if (auth == signal) message("Biometric not recognized. No certificate signed.");
                        }
                    });
        } catch (Exception e) {
            auth = null;
            signal.cancel();
            setBusy(false);
            message("Biometric prompt failed: " + failure(e));
        }
    }

    @Override protected void onStart() {
        super.onStart();
        foreground = true;
    }

    @Override protected void onStop() {
        foreground = false;
        // Never allow an outstanding biometric operation to survive backgrounding.
        if (reviewDialog != null) { reviewDialog.dismiss(); reviewDialog = null; }
        if (auth != null) {
            CancellationSignal signal = auth;
            auth = null;
            signal.cancel();
            setBusy(false);
            message("Authorization canceled when app left foreground");
        }
        super.onStop();
    }
}
