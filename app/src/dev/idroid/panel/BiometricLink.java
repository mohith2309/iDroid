// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.annotation.TargetApi;
import android.app.Activity;
import android.content.Context;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.os.Build;
import android.os.CancellationSignal;
import android.util.Log;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * The client end of ikernel's biometry link (kernel/biometric.h): raises Android's own
 * BiometricPrompt when the iOS guest evaluates a device-owner policy that biometry may
 * satisfy, and reports only whether Android recognised the owner.
 *
 * No face or fingerprint data crosses the socket. Android matches against the templates it
 * already holds in its own TEE and this link forwards the verdict, so iDroid never sees,
 * stores, or transmits a biometric template or image. A prompt is raised only for a request
 * the guest made, and a request can only be answered truthfully: nothing here reports a
 * success Android did not report.
 */
final class BiometricLink {
    private static final String TAG = "iDroid";

    static final int REPORT_MAGIC = 0x4D424449;   // 'IDBM' capability, to ikernel
    static final int REQUEST_MAGIC = 0x52424449;  // 'IDBR' authenticate, from ikernel
    static final int RESULT_MAGIC = 0x41424449;   // 'IDBA' outcome, to ikernel

    static final int CAP_NONE = 0;
    static final int CAP_UNAVAILABLE = 1;
    static final int CAP_UNENROLLED = 2;
    static final int CAP_ENROLLED = 3;

    static final int KIND_UNKNOWN = 0;
    static final int KIND_FINGERPRINT = 1;
    static final int KIND_FACE = 2;

    static final int OUTCOME_SUCCESS = 0;
    static final int OUTCOME_FAILED = 1;
    static final int OUTCOME_CANCELLED = 2;
    static final int OUTCOME_LOCKOUT = 3;
    static final int OUTCOME_ERROR = 4;

    private static final int OP_AUTHENTICATE = 0;
    private static final int OP_CANCEL = 1;

    private static BiometricLink instance;

    private final Context app;
    private final Object lock = new Object();
    private volatile boolean running = true;
    private int pokeGen;
    private LocalSocket socket;
    private int lastCapability = -1;
    private int lastKind = -1;
    private int lastStrong = -1;

    /** The prompt currently up, so a cancel from the guest can take it down. */
    private CancellationSignal pending;
    private int pendingSeq;

    private BiometricLink(Context c) {
        app = c;
    }

    static File socketPath(Context c) {
        return new File(Kernel.home(c), "biometric.sock");
    }

    static synchronized void start(Context c) {
        if (instance != null) return;
        instance = new BiometricLink(c.getApplicationContext());
        new Thread(instance::begin, "biometric-link").start();
    }

    /** Wakes any reconnect backoff immediately when a new ikernel process starts. */
    static void poke() {
        BiometricLink b;
        synchronized (BiometricLink.class) {
            b = instance;
        }
        if (b == null) return;
        synchronized (b.lock) {
            b.pokeGen++;
            b.lock.notifyAll();
        }
    }

    /** Drops the link and any prompt still up (e.g. on Kernel.shutdown()). */
    static void stop() {
        BiometricLink b;
        synchronized (BiometricLink.class) {
            b = instance;
            instance = null;
        }
        if (b == null) return;
        b.running = false;
        b.cancelPending();
        synchronized (b.lock) {
            b.pokeGen++;
            b.lock.notifyAll();
            closeQuietly(b.socket);
            b.socket = null;
        }
    }

    /** Re-reports capability when the owner may have enrolled or removed biometrics. */
    static void onResume(Context c) {
        BiometricLink b;
        synchronized (BiometricLink.class) {
            b = instance;
        }
        if (b != null) b.publishCapability(true);
    }

    private void begin() {
        long backoffMs = 250;
        while (running) {
            LocalSocket s = null;
            try {
                File path = socketPath(app);
                s = new LocalSocket();
                s.connect(new LocalSocketAddress(path.getAbsolutePath(), LocalSocketAddress.Namespace.FILESYSTEM));
                synchronized (lock) {
                    socket = s;
                }
                backoffMs = 250;
                session(s);
            } catch (IOException e) {
                // ikernel is not up, or went away: fall through to the backoff below.
            } finally {
                cancelPending();
                synchronized (lock) {
                    if (socket == s) socket = null;
                }
                closeQuietly(s);
                lastCapability = lastKind = lastStrong = -1;
            }
            if (!running) break;
            synchronized (lock) {
                int gen = pokeGen;
                try {
                    if (gen == pokeGen) lock.wait(backoffMs);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    return;
                }
            }
            backoffMs = Math.min(backoffMs * 2, 4000);
        }
    }

    private void session(LocalSocket s) throws IOException {
        InputStream in = s.getInputStream();
        publishCapability(true);
        byte[] rec = new byte[16];
        int have = 0;
        while (running) {
            int n = in.read(rec, have, rec.length - have);
            if (n < 0) return;
            have += n;
            if (have < rec.length) continue;
            have = 0;
            ByteBuffer b = ByteBuffer.wrap(rec).order(ByteOrder.LITTLE_ENDIAN);
            int magic = b.getInt();
            int seq = b.getInt();
            int op = b.getInt();
            if (magic != REQUEST_MAGIC) {
                Log.w(TAG, "biometric link: unknown record " + Integer.toHexString(magic));
                return;
            }
            if (op == OP_CANCEL) {
                cancelSeq(seq);
            } else if (op == OP_AUTHENTICATE) {
                authenticate(seq);
            }
        }
    }

    /** Android's view of the phone's biometry, as a Capability in kernel/biometric.h. */
    private int capability() {
        if (Build.VERSION.SDK_INT < 29) return CAP_NONE;
        BiometricManager bm = app.getSystemService(BiometricManager.class);
        if (bm == null) return CAP_NONE;
        int status;
        if (Build.VERSION.SDK_INT >= 30) {
            status = bm.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG);
        } else {
            status = bm.canAuthenticate();
        }
        switch (status) {
            case BiometricManager.BIOMETRIC_SUCCESS:
                return CAP_ENROLLED;
            case BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED:
                return CAP_UNENROLLED;
            case BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE:
                return CAP_UNAVAILABLE;
            case BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE:
            default:
                return CAP_NONE;
        }
    }

    /**
     * Which sensor guards the phone, from the features the platform declares. Android does
     * not say which enrolled modality a prompt will use, so a phone with both is reported as
     * a face: that is the one iOS names, and the kind only labels the prompt.
     */
    private int kind() {
        android.content.pm.PackageManager pm = app.getPackageManager();
        if (Build.VERSION.SDK_INT >= 29 && pm.hasSystemFeature(android.content.pm.PackageManager.FEATURE_FACE)) {
            return KIND_FACE;
        }
        if (pm.hasSystemFeature(android.content.pm.PackageManager.FEATURE_FINGERPRINT)) {
            return KIND_FINGERPRINT;
        }
        return KIND_UNKNOWN;
    }

    private void publishCapability(boolean force) {
        int cap = capability();
        int k = kind();
        int strong = Build.VERSION.SDK_INT >= 30 ? 1 : 0;
        if (!force && cap == lastCapability && k == lastKind && strong == lastStrong) return;
        lastCapability = cap;
        lastKind = k;
        lastStrong = strong;
        ByteBuffer b = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(REPORT_MAGIC).putInt(cap).putInt(k).putInt(strong);
        write(b.array());
    }

    private void authenticate(int seq) {
        if (Build.VERSION.SDK_INT < 28) {
            reply(seq, OUTCOME_ERROR, 0);
            return;
        }
        Activity a = MainActivity.visible();
        if (a == null) {
            // The system prompt needs a foregrounded activity to appear over. Answering
            // "error" leaves the policy unsatisfied, which is what the guest saw before.
            Log.i(TAG, "biometric link: no visible activity for seq " + seq);
            reply(seq, OUTCOME_ERROR, 0);
            return;
        }
        if (capability() != CAP_ENROLLED) {
            reply(seq, OUTCOME_ERROR, 0);
            return;
        }
        CancellationSignal signal = new CancellationSignal();
        synchronized (lock) {
            cancelLocked();
            pending = signal;
            pendingSeq = seq;
        }
        a.runOnUiThread(() -> showPrompt(a, seq, signal));
    }

    @TargetApi(28)
    private void showPrompt(Activity a, int seq, CancellationSignal signal) {
        try {
            BiometricPrompt.Builder builder = new BiometricPrompt.Builder(a)
                    .setTitle(a.getString(R.string.biometric_title))
                    .setSubtitle(a.getString(R.string.biometric_subtitle))
                    .setNegativeButton(a.getString(android.R.string.cancel), a.getMainExecutor(),
                            (dialog, which) -> {});
            if (Build.VERSION.SDK_INT >= 29) builder.setConfirmationRequired(false);
            builder.build().authenticate(signal, a.getMainExecutor(), new BiometricPrompt.AuthenticationCallback() {
                @Override public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
                    finish(seq, OUTCOME_SUCCESS, 0);
                }

                @Override public void onAuthenticationError(int code, CharSequence message) {
                    finish(seq, outcomeFor(code), code);
                }

                // onAuthenticationFailed is a presented-and-did-not-match: the prompt stays
                // up and Android lets the owner try again, so there is nothing to report yet.
                @Override public void onAuthenticationFailed() {}
            });
        } catch (RuntimeException e) {
            Log.w(TAG, "biometric link: prompt for seq " + seq + " failed: " + e);
            finish(seq, OUTCOME_ERROR, 0);
        }
    }

    @TargetApi(28)
    private static int outcomeFor(int code) {
        switch (code) {
            case BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED:
            case BiometricPrompt.BIOMETRIC_ERROR_NEGATIVE_BUTTON:
            case BiometricPrompt.BIOMETRIC_ERROR_CANCELED:
                return OUTCOME_CANCELLED;
            case BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT:
            case BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT_PERMANENT:
                return OUTCOME_LOCKOUT;
            case BiometricPrompt.BIOMETRIC_ERROR_TIMEOUT:
                return OUTCOME_FAILED;
            default:
                return OUTCOME_ERROR;
        }
    }

    private void finish(int seq, int outcome, int code) {
        synchronized (lock) {
            if (pendingSeq != seq) return;  // already answered or cancelled
            pending = null;
            pendingSeq = 0;
        }
        reply(seq, outcome, code);
    }

    private void reply(int seq, int outcome, int code) {
        ByteBuffer b = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(RESULT_MAGIC).putInt(seq).putInt(outcome).putInt(code);
        write(b.array());
    }

    private void cancelSeq(int seq) {
        synchronized (lock) {
            if (pendingSeq != seq) return;
            cancelLocked();
        }
    }

    private void cancelPending() {
        synchronized (lock) {
            cancelLocked();
        }
    }

    /** Under {@link #lock}. */
    private void cancelLocked() {
        if (pending != null) {
            try {
                pending.cancel();
            } catch (RuntimeException e) {
                // The prompt is already gone.
            }
        }
        pending = null;
        pendingSeq = 0;
    }

    private void write(byte[] bytes) {
        LocalSocket s;
        synchronized (lock) {
            s = socket;
        }
        if (s == null) return;
        try {
            OutputStream out = s.getOutputStream();
            out.write(bytes);
            out.flush();
        } catch (IOException e) {
            closeQuietly(s);
            synchronized (lock) {
                if (socket == s) socket = null;
            }
        }
    }

    private static void closeQuietly(LocalSocket s) {
        if (s == null) return;
        try {
            s.close();
        } catch (IOException e) {
            // Closing on the way out.
        }
    }
}
