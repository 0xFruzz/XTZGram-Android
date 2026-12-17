package org.telegram.messenger.xtzgram;

import android.content.SharedPreferences;
import android.os.Build;
import android.util.Base64;

import org.telegram.messenger.AndroidUtilities;
import org.telegram.messenger.FileLog;
import org.telegram.messenger.MessagesController;
import org.telegram.messenger.NotificationCenter;
import org.telegram.messenger.SharedConfig;
import org.telegram.messenger.UserConfig;
import org.telegram.tgnet.ConnectionsManager;
import org.telegram.utils.proxy.ProxySettings;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

/**
 * Native in-process Telegram MTProxy-to-WebSocket bridge (Flowseal/tg-ws-proxy protocol).
 * Listens on 127.0.0.1:<port> with a local dd-secret, extracts target DC from the 64-byte
 * obfuscated2 handshake, splits MTProto transport frames, and tunnels over:
 *   1. Direct / SNI-fronted TLS WebSocket to Telegram kws{dc} edge IPs
 *   2. Cloudflare-proxied WebSocket mirrors (TLS:443 & HTTP:80) — Flowseal domain pool
 *   3. Direct TCP fallback
 * Remembers the last winning route so subsequent connections connect in < 300ms.
 */
public final class XtzWsProxy {

    private static final int DEFAULT_PORT = 1443;
    private static final int PORT_ATTEMPTS = 20;
    private static final int CLIENT_HANDSHAKE_TIMEOUT_MS = 10000;
    private static final int WS_CONNECT_TIMEOUT_MS = 3500;
    private static final int CF_CONNECT_TIMEOUT_MS = 3500;
    private static final int TCP_FALLBACK_TIMEOUT_MS = 4000;
    private static final int SOCKET_BUFFER_SIZE = 128 * 1024;
    private static final String FRONTING_SNI = "sprinthost.ru";
    private static final String CFPROXY_DOMAINS_URL =
        "https://raw.githubusercontent.com/Flowseal/tg-ws-proxy/main/.github/cfproxy-domains.txt";

    private static final int PROTO_ABRIDGED = 0xEFEFEFEF;
    private static final int PROTO_INTERMEDIATE = 0xEEEEEEEE;
    private static final int PROTO_PADDED_INTERMEDIATE = 0xDDDDDDDD;

    private static final byte[] ZERO_64 = new byte[64];
    private static final byte[] LOOPBACK_BYTES = new byte[] { 127, 0, 0, 1 };

    private static final Map<Integer, String[]> DC_WS_IPS = new HashMap<>();
    private static final Map<Integer, String> DC_FALLBACK_IPS = new HashMap<>();
    private static final Map<Integer, String> DC_TEST_IPS = new HashMap<>();

    // Flowseal/tg-ws-proxy built-in encoded CF proxy domain list (decoded at startup)
    private static final String[] CFPROXY_ENC = new String[] {
        "virkgj.com",
        "vmmzovy.com",
        "mkuosckvso.com",
        "zaewayzmplad.com",
        "twdmbzcm.com",
        "awzwsldi.com",
        "clngqrflngqin.com",
        "tjacxbqtj.com",
        "bxaxtxmrw.com",
        "dmohrsgmohcrwb.com",
        "vwbmtmoi.com",
        "khgrre.com",
        "ulihssf.com",
        "tmhqsdqmfpmk.com",
        "xwuwoqbm.com",
        "orgcnunpj.com",
        "zhkuldz.com",
        "zypoljnslxa.com",
        "efabnxaowuzs.com",
        "zaftuzsftqdq.com"
    };

    private static final CopyOnWriteArrayList<String> cfDomains = new CopyOnWriteArrayList<>();
    private static volatile boolean cfRefreshStarted = false;

    static {
        DC_WS_IPS.put(1, new String[] { "149.154.174.100" });
        DC_WS_IPS.put(2, new String[] { "149.154.167.220", "149.154.167.99" });
        DC_WS_IPS.put(3, new String[] { "149.154.174.100" });
        DC_WS_IPS.put(4, new String[] { "149.154.167.220", "149.154.167.99" });
        DC_WS_IPS.put(5, new String[] { "149.154.170.100" });
        DC_WS_IPS.put(203, new String[] { "149.154.167.220", "149.154.167.99" });

        DC_FALLBACK_IPS.put(1, "149.154.175.50");
        DC_FALLBACK_IPS.put(2, "149.154.167.51");
        DC_FALLBACK_IPS.put(3, "149.154.175.100");
        DC_FALLBACK_IPS.put(4, "149.154.167.91");
        DC_FALLBACK_IPS.put(5, "149.154.171.5");
        DC_FALLBACK_IPS.put(203, "91.105.192.100");

        DC_TEST_IPS.put(1, "149.154.175.10");
        DC_TEST_IPS.put(2, "149.154.167.40");
        DC_TEST_IPS.put(3, "149.154.175.117");

        for (String enc : CFPROXY_ENC) {
            String decoded = decodeCfDomain(enc);
            if (isValidDomain(decoded)) {
                cfDomains.add(decoded);
            }
        }
    }

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Object LOCK = new Object();

    private static volatile boolean running = false;
    private static volatile int boundPort = 0;
    private static volatile String activeSecretHex = "";
    private static volatile ServerSocket serverSocket;
    private static volatile ExecutorService executor;

    // Adaptive routing state (remembers fastest working route on current network)
    private static volatile boolean preferFronting = true;
    private static volatile boolean preferCfOverDirect = false;
    private static volatile boolean preferCfTls = true;
    private static volatile String preferredCfDomain = null;
    private static volatile String lastRoute = "";
    private static volatile String lastError = "";

    private static final AtomicInteger totalConnections = new AtomicInteger(0);
    private static final AtomicInteger activeConnections = new AtomicInteger(0);
    private static final AtomicInteger wsConnections = new AtomicInteger(0);
    private static final AtomicInteger cfConnections = new AtomicInteger(0);
    private static final AtomicInteger fallbackConnections = new AtomicInteger(0);

    private static volatile SSLSocketFactory frontingSocketFactory;

    private XtzWsProxy() {
    }

    public static boolean isRunning() {
        return running;
    }

    public static int getBoundPort() {
        return boundPort;
    }

    public static int getActiveConnections() {
        return activeConnections.get();
    }

    public static int getWsConnections() {
        return wsConnections.get();
    }

    public static boolean isInternalProxy(SharedConfig.ProxyInfo info) {
        if (info == null || info.settings == null) {
            return false;
        }
        if (!"127.0.0.1".equals(info.settings.getAddress())) {
            return false;
        }
        String secret = info.settings.getSecret();
        if (secret == null || !secret.startsWith("dd")) {
            return false;
        }
        String expected = "dd" + XtzConfig.getOrCreateWsProxySecret();
        if (expected.equalsIgnoreCase(secret)) {
            return true;
        }
        int p = info.settings.getPort();
        return p == DEFAULT_PORT || p == XtzConfig.getWsProxyPort() || (boundPort > 0 && p == boundPort);
    }

    public static String getStatusText(boolean ru) {
        if (!running) {
            if (lastError != null && !lastError.isEmpty()) {
                return (ru ? "Ошибка: " : "Error: ") + lastError;
            }
            return ru ? "Выключен" : "Stopped";
        }
        StringBuilder sb = new StringBuilder();
        sb.append(String.format(
            Locale.US,
            ru ? "127.0.0.1:%d • акт: %d • WS: %d" : "127.0.0.1:%d • act: %d • WS: %d",
            boundPort,
            activeConnections.get(),
            wsConnections.get()
        ));
        if (cfConnections.get() > 0) {
            sb.append(" • CF: ").append(cfConnections.get());
        }
        if (lastRoute != null && !lastRoute.isEmpty()) {
            sb.append(" [").append(lastRoute).append("]");
        } else if (lastError != null && !lastError.isEmpty() && wsConnections.get() == 0) {
            sb.append(" • ").append(lastError);
        }
        return sb.toString();
    }

    /**
     * Called early in ApplicationLoader BEFORE ConnectionsManager.getInstance() so
     * 127.0.0.1:<port> is already accepting sockets before tgnet opens its first connection.
     */
    public static void ensureServerStarted() {
        if (!XtzConfig.isWsProxyEnabled()) {
            return;
        }
        startServerOnly();
    }

    public static void syncWithConfig() {
        if (XtzConfig.isWsProxyEnabled()) {
            startAndApplyProxy();
        } else {
            stopAndDisableProxy();
        }
    }

    public static void restart() {
        synchronized (LOCK) {
            stopInternal();
            preferFronting = true;
            preferCfOverDirect = false;
            preferCfTls = true;
            preferredCfDomain = null;
            lastRoute = "";
            lastError = "";
        }
        if (XtzConfig.isWsProxyEnabled()) {
            startAndApplyProxy();
        }
    }

    private static boolean startServerOnly() {
        synchronized (LOCK) {
            if (running && serverSocket != null && !serverSocket.isClosed() && boundPort > 0) {
                return true;
            }
            String secretHex = XtzConfig.getOrCreateWsProxySecret();
            byte[] secretBytes = hexToBytes(secretHex);
            int preferredPort = XtzConfig.getWsProxyPort();
            if (preferredPort < 1024 || preferredPort > 65000) {
                preferredPort = DEFAULT_PORT;
            }

            ServerSocket ss = null;
            int chosenPort = preferredPort;
            Throwable lastBindErr = null;
            try {
                InetAddress loopback = InetAddress.getByAddress(LOOPBACK_BYTES);
                for (int i = 0; i < PORT_ATTEMPTS; i++) {
                    int candidate = preferredPort + i;
                    try {
                        ServerSocket s = new ServerSocket();
                        s.setReuseAddress(true);
                        s.bind(new InetSocketAddress(loopback, candidate), 128);
                        ss = s;
                        chosenPort = candidate;
                        break;
                    } catch (Throwable t) {
                        lastBindErr = t;
                    }
                }
                if (ss == null) {
                    ServerSocket s = new ServerSocket();
                    s.setReuseAddress(true);
                    s.bind(new InetSocketAddress(loopback, 0), 128);
                    ss = s;
                    chosenPort = s.getLocalPort();
                }
            } catch (Throwable t) {
                lastBindErr = t;
            }

            if (ss == null) {
                lastError = lastBindErr != null ? shortErr(lastBindErr) : "bind failed";
                FileLog.e("XtzWsProxy: failed to bind local socket", lastBindErr);
                return false;
            }

            serverSocket = ss;
            boundPort = chosenPort;
            activeSecretHex = secretHex;
            XtzConfig.setWsProxyPort(chosenPort);
            running = true;
            lastError = "";

            ExecutorService pool = Executors.newCachedThreadPool(r -> {
                Thread t = new Thread(r, "XtzWsProxy-worker");
                t.setDaemon(true);
                return t;
            });
            executor = pool;

            final ServerSocket listenSocket = ss;
            Thread acceptThread = new Thread(() -> acceptLoop(listenSocket, secretBytes, pool), "XtzWsProxy-accept");
            acceptThread.setDaemon(true);
            acceptThread.start();

            startCfDomainRefreshOnce();
            return true;
        }
    }

    public static void startAndApplyProxy() {
        boolean started = startServerOnly();
        if (started) {
            final int port = boundPort;
            final String secret = activeSecretHex;
            if (port > 0 && secret != null && !secret.isEmpty()) {
                applyTelegramProxy(port, secret);
            }
            return;
        }
        // Fallback: if binding was blocked on caller thread (e.g. strict OEM main-thread policy), bind async
        Thread binder = new Thread(() -> {
            if (startServerOnly()) {
                final int port = boundPort;
                final String secret = activeSecretHex;
                AndroidUtilities.runOnUIThread(() -> {
                    if (running && port > 0 && secret != null && !secret.isEmpty()) {
                        applyTelegramProxy(port, secret);
                    }
                });
            }
        }, "XtzWsProxy-bind");
        binder.setDaemon(true);
        binder.start();
    }

    public static void stopAndDisableProxy() {
        String secretToDisable;
        synchronized (LOCK) {
            secretToDisable = activeSecretHex;
            stopInternal();
        }
        disableOurTelegramProxy(secretToDisable);
    }

    private static void stopInternal() {
        running = false;
        ServerSocket ss = serverSocket;
        serverSocket = null;
        if (ss != null) {
            try {
                ss.close();
            } catch (IOException ignored) {
            }
        }
        ExecutorService pool = executor;
        executor = null;
        if (pool != null) {
            pool.shutdownNow();
        }
        boundPort = 0;
    }

    private static void applyTelegramProxy(int port, String secretHex) {
        try {
            SharedConfig.loadProxyList();
            String ddSecret = "dd" + secretHex;
            ProxySettings settings = ProxySettings.builder()
                .setType(ProxySettings.Type.MTPROTO)
                .setAddress("127.0.0.1")
                .setPort(port)
                .setSecret(ddSecret)
                .build();

            // Remove stale local XTZGram proxy entries with different ports
            ArrayList<SharedConfig.ProxyInfo> toRemove = new ArrayList<>();
            SharedConfig.ProxyInfo existing = null;
            for (SharedConfig.ProxyInfo info : SharedConfig.proxyList) {
                if ("127.0.0.1".equals(info.settings.getAddress())
                    && info.settings.getSecret() != null
                    && info.settings.getSecret().endsWith(secretHex)) {
                    if (info.settings.getPort() == port) {
                        existing = info;
                    } else {
                        toRemove.add(info);
                    }
                }
            }
            for (SharedConfig.ProxyInfo stale : toRemove) {
                SharedConfig.proxyList.remove(stale);
            }
            SharedConfig.ProxyInfo target = existing != null ? existing : SharedConfig.addProxy(new SharedConfig.ProxyInfo(settings));
            SharedConfig.currentProxy = target;
            SharedConfig.saveProxyList();

            SharedPreferences.Editor editor = MessagesController.getGlobalMainSettings().edit();
            editor.putBoolean("proxy_enabled", true);
            target.settings.toSharedPreferences(editor);
            editor.apply();

            ConnectionsManager.setProxySettings(true, target.settings);
            for (int a = 0; a < UserConfig.MAX_ACCOUNT_COUNT; a++) {
                try {
                    ConnectionsManager cm = ConnectionsManager.getInstance(a);
                    if (cm != null) {
                        cm.checkConnection();
                        cm.resumeNetworkMaybe();
                    }
                } catch (Throwable ignored) {
                }
            }
            NotificationCenter.getGlobalInstance().postNotificationName(NotificationCenter.proxySettingsChanged);
        } catch (Throwable t) {
            lastError = shortErr(t);
            FileLog.e("XtzWsProxy: failed to apply Telegram proxy", t);
        }
    }

    private static void disableOurTelegramProxy(String secretHex) {
        try {
            SharedConfig.loadProxyList();
            ArrayList<SharedConfig.ProxyInfo> toRemove = new ArrayList<>();
            for (SharedConfig.ProxyInfo info : SharedConfig.proxyList) {
                if (isInternalProxy(info) || ("127.0.0.1".equals(info.settings.getAddress())
                    && info.settings.getSecret() != null && !secretHex.isEmpty()
                    && info.settings.getSecret().endsWith(secretHex))) {
                    toRemove.add(info);
                }
            }
            for (SharedConfig.ProxyInfo stale : toRemove) {
                SharedConfig.proxyList.remove(stale);
            }
            SharedConfig.ProxyInfo cur = SharedConfig.currentProxy;
            boolean activeIsOurs = isInternalProxy(cur) || (cur != null && "127.0.0.1".equals(cur.settings.getAddress())
                && cur.settings.getSecret() != null
                && (secretHex.isEmpty() || cur.settings.getSecret().endsWith(secretHex)));
            if (activeIsOurs) {
                SharedConfig.currentProxy = null;
                SharedPreferences.Editor editor = MessagesController.getGlobalMainSettings().edit();
                editor.putBoolean("proxy_enabled", false);
                editor.apply();
                ConnectionsManager.setProxySettings(false, null);
            }
            if (activeIsOurs || !toRemove.isEmpty()) {
                SharedConfig.saveProxyList();
                NotificationCenter.getGlobalInstance().postNotificationName(NotificationCenter.proxySettingsChanged);
            }
        } catch (Throwable t) {
            FileLog.e("XtzWsProxy: failed to disable Telegram proxy", t);
        }
    }

    private static void acceptLoop(ServerSocket ss, byte[] secretBytes, ExecutorService pool) {
        while (running && !ss.isClosed()) {
            try {
                Socket client = ss.accept();
                try {
                    client.setTcpNoDelay(true);
                    client.setReceiveBufferSize(SOCKET_BUFFER_SIZE);
                    client.setSendBufferSize(SOCKET_BUFFER_SIZE);
                } catch (Throwable ignored) {
                }
                pool.execute(() -> handleClient(client, secretBytes, pool));
            } catch (IOException e) {
                if (running) {
                    try {
                        Thread.sleep(200);
                    } catch (InterruptedException ie) {
                        break;
                    }
                }
            }
        }
    }

    private static void handleClient(Socket client, byte[] secretBytes, ExecutorService pool) {
        totalConnections.incrementAndGet();
        activeConnections.incrementAndGet();
        try {
            client.setSoTimeout(CLIENT_HANDSHAKE_TIMEOUT_MS);
            InputStream clientIn = new BufferedInputStream(client.getInputStream(), 16384);
            OutputStream clientOut = client.getOutputStream();

            byte[] handshake = readExact(clientIn, 64);
            client.setSoTimeout(0);

            HandshakeResult hr = parseClientHandshake(handshake, secretBytes);
            if (hr == null) {
                lastError = "bad handshake";
                return;
            }

            int dc = hr.dcId;
            boolean isTest = false;
            if (dc >= 10000) {
                isTest = true;
                dc -= 10000;
            }
            if (dc <= 0 || dc > 250) {
                lastError = "bad dc " + dc;
                return;
            }

            int dcIdx = hr.isMedia ? -dc : dc;
            byte[] relayInit = generateRelayInit(hr.protoTag, dcIdx);
            CryptoCtx ctx = buildCryptoCtx(hr.decPrekeyAndIv, secretBytes, relayInit);

            RawWebSocket ws = connectWebSocketSmart(dc, hr.isMedia, isTest);
            if (ws != null) {
                wsConnections.incrementAndGet();
                try {
                    ws.sendBinary(relayInit);
                    bridgeWebSocket(client, clientIn, clientOut, ws, ctx, hr.protoInt);
                } finally {
                    ws.closeQuietly();
                }
                return;
            }

            // Direct TCP fallback when WS and CF mirrors are all unavailable
            String fallbackIp = isTest ? DC_TEST_IPS.get(dc) : DC_FALLBACK_IPS.get(dc);
            if (fallbackIp != null) {
                fallbackConnections.incrementAndGet();
                lastRoute = "TCP";
                bridgeTcpFallback(client, clientIn, clientOut, fallbackIp, 443, relayInit, ctx);
            }
        } catch (Throwable t) {
            if (running) {
                lastError = shortErr(t);
            }
        } finally {
            activeConnections.decrementAndGet();
            closeQuietly(client);
        }
    }

    private static final class HandshakeResult {
        final int dcId;
        final boolean isMedia;
        final byte[] protoTag;
        final int protoInt;
        final byte[] decPrekeyAndIv;

        HandshakeResult(int dcId, boolean isMedia, byte[] protoTag, int protoInt, byte[] decPrekeyAndIv) {
            this.dcId = dcId;
            this.isMedia = isMedia;
            this.protoTag = protoTag;
            this.protoInt = protoInt;
            this.decPrekeyAndIv = decPrekeyAndIv;
        }
    }

    private static HandshakeResult parseClientHandshake(byte[] handshake, byte[] secret) throws Exception {
        byte[] prekeyAndIv = new byte[48];
        System.arraycopy(handshake, 8, prekeyAndIv, 0, 48);

        byte[] prekey = new byte[32];
        byte[] iv = new byte[16];
        System.arraycopy(prekeyAndIv, 0, prekey, 0, 32);
        System.arraycopy(prekeyAndIv, 32, iv, 0, 16);

        byte[] decKey = sha256Concat(prekey, secret);
        Cipher dec = newAesCtr(decKey, iv);
        byte[] decrypted = dec.update(handshake);
        if (decrypted == null || decrypted.length < 64) {
            return null;
        }

        int tag = ((decrypted[56] & 0xFF) << 24)
            | ((decrypted[57] & 0xFF) << 16)
            | ((decrypted[58] & 0xFF) << 8)
            | (decrypted[59] & 0xFF);
        if (tag != PROTO_ABRIDGED && tag != PROTO_INTERMEDIATE && tag != PROTO_PADDED_INTERMEDIATE) {
            return null;
        }

        short dcIdx = (short) ((decrypted[60] & 0xFF) | ((decrypted[61] & 0xFF) << 8));
        int dcId = Math.abs((int) dcIdx);
        boolean isMedia = dcIdx < 0;
        byte[] protoTag = new byte[] { decrypted[56], decrypted[57], decrypted[58], decrypted[59] };
        return new HandshakeResult(dcId, isMedia, protoTag, tag, prekeyAndIv);
    }

    private static byte[] generateRelayInit(byte[] protoTag, int dcIdx) throws Exception {
        byte[] rnd = new byte[64];
        while (true) {
            RANDOM.nextBytes(rnd);
            int b0 = rnd[0] & 0xFF;
            if (b0 == 0xEF) continue;
            int first4 = ((rnd[0] & 0xFF) << 24) | ((rnd[1] & 0xFF) << 16) | ((rnd[2] & 0xFF) << 8) | (rnd[3] & 0xFF);
            if (first4 == 0x48454144 || first4 == 0x504F5354 || first4 == 0x47455420
                || first4 == 0xEEEEEEEE || first4 == 0xDDDDDDDD || first4 == 0x16030102 || first4 == 0x4F505449) {
                continue;
            }
            if (rnd[4] == 0 && rnd[5] == 0 && rnd[6] == 0 && rnd[7] == 0) continue;
            break;
        }

        byte[] encKey = new byte[32];
        byte[] encIv = new byte[16];
        System.arraycopy(rnd, 8, encKey, 0, 32);
        System.arraycopy(rnd, 40, encIv, 0, 16);

        Cipher enc = newAesCtr(encKey, encIv);
        byte[] encryptedFull = enc.update(rnd);

        byte[] tailPlain = new byte[8];
        System.arraycopy(protoTag, 0, tailPlain, 0, 4);
        tailPlain[4] = (byte) (dcIdx & 0xFF);
        tailPlain[5] = (byte) ((dcIdx >> 8) & 0xFF);
        byte[] pad = new byte[2];
        RANDOM.nextBytes(pad);
        tailPlain[6] = pad[0];
        tailPlain[7] = pad[1];

        for (int i = 0; i < 8; i++) {
            byte keystream = (byte) (encryptedFull[56 + i] ^ rnd[56 + i]);
            rnd[56 + i] = (byte) (tailPlain[i] ^ keystream);
        }
        return rnd;
    }

    private static final class CryptoCtx {
        final Cipher cltDec;
        final Cipher cltEnc;
        final Cipher tgEnc;
        final Cipher tgDec;

        CryptoCtx(Cipher cltDec, Cipher cltEnc, Cipher tgEnc, Cipher tgDec) {
            this.cltDec = cltDec;
            this.cltEnc = cltEnc;
            this.tgEnc = tgEnc;
            this.tgDec = tgDec;
        }
    }

    private static CryptoCtx buildCryptoCtx(byte[] clientPrekeyAndIv, byte[] secret, byte[] relayInit) throws Exception {
        byte[] cltDecPrekey = new byte[32];
        byte[] cltDecIv = new byte[16];
        System.arraycopy(clientPrekeyAndIv, 0, cltDecPrekey, 0, 32);
        System.arraycopy(clientPrekeyAndIv, 32, cltDecIv, 0, 16);
        byte[] cltDecKey = sha256Concat(cltDecPrekey, secret);

        byte[] revClient = reverse(clientPrekeyAndIv);
        byte[] cltEncPrekey = new byte[32];
        byte[] cltEncIv = new byte[16];
        System.arraycopy(revClient, 0, cltEncPrekey, 0, 32);
        System.arraycopy(revClient, 32, cltEncIv, 0, 16);
        byte[] cltEncKey = sha256Concat(cltEncPrekey, secret);

        Cipher cltDec = newAesCtr(cltDecKey, cltDecIv);
        Cipher cltEnc = newAesCtr(cltEncKey, cltEncIv);
        cltDec.update(ZERO_64);

        byte[] relayKeyIv = new byte[48];
        System.arraycopy(relayInit, 8, relayKeyIv, 0, 48);
        byte[] relayEncKey = new byte[32];
        byte[] relayEncIv = new byte[16];
        System.arraycopy(relayKeyIv, 0, relayEncKey, 0, 32);
        System.arraycopy(relayKeyIv, 32, relayEncIv, 0, 16);

        byte[] revRelay = reverse(relayKeyIv);
        byte[] relayDecKey = new byte[32];
        byte[] relayDecIv = new byte[16];
        System.arraycopy(revRelay, 0, relayDecKey, 0, 32);
        System.arraycopy(revRelay, 32, relayDecIv, 0, 16);

        Cipher tgEnc = newAesCtr(relayEncKey, relayEncIv);
        Cipher tgDec = newAesCtr(relayDecKey, relayDecIv);
        tgEnc.update(ZERO_64);

        return new CryptoCtx(cltDec, cltEnc, tgEnc, tgDec);
    }

    private static List<String> wsDomains(int dc, boolean isMedia) {
        int mapped = (dc == 203) ? 2 : dc;
        List<String> list = new ArrayList<>(2);
        if (isMedia) {
            list.add("kws" + mapped + "-1.web.telegram.org");
        }
        list.add("kws" + mapped + ".web.telegram.org");
        return list;
    }

    private static RawWebSocket connectWebSocketSmart(int dc, boolean isMedia, boolean isTest) {
        String path = isTest ? "/apiws_test" : "/apiws";
        int mappedDc = (dc == 203) ? 2 : dc;

        if (!isTest && preferCfOverDirect) {
            RawWebSocket cf = connectCfProxy(mappedDc, path);
            if (cf != null) {
                return cf;
            }
            RawWebSocket direct = connectDirectTelegramWs(dc, isMedia, isTest, path);
            if (direct != null) {
                preferCfOverDirect = false;
                return direct;
            }
            return null;
        }

        RawWebSocket direct = connectDirectTelegramWs(dc, isMedia, isTest, path);
        if (direct != null) {
            return direct;
        }

        if (!isTest) {
            RawWebSocket cf = connectCfProxy(mappedDc, path);
            if (cf != null) {
                preferCfOverDirect = true;
                return cf;
            }
        }
        return null;
    }

    private static RawWebSocket connectDirectTelegramWs(int dc, boolean isMedia, boolean isTest, String path) {
        List<String> domains = wsDomains(dc, isMedia);
        String[] pinnedIps = isTest ? null : DC_WS_IPS.get(dc);
        boolean[] modes = preferFronting ? new boolean[] { true, false } : new boolean[] { false, true };

        if (pinnedIps != null && pinnedIps.length > 0) {
            // Try preferred mode on primary pinned IP first so connection stays < 300ms
            for (boolean fronted : modes) {
                for (String domain : domains) {
                    RawWebSocket ws = tryConnectWs(
                        pinnedIps[0],
                        domain,
                        path,
                        fronted ? FRONTING_SNI : domain,
                        true,
                        WS_CONNECT_TIMEOUT_MS
                    );
                    if (ws != null) {
                        preferFronting = fronted;
                        lastRoute = fronted ? "WS-Front" : "WS-Direct";
                        lastError = "";
                        return ws;
                    }
                }
            }
            // Try secondary pinned IP if present (e.g. 149.154.167.99)
            for (int i = 1; i < pinnedIps.length; i++) {
                String domain = domains.get(domains.size() - 1);
                for (boolean fronted : modes) {
                    RawWebSocket ws = tryConnectWs(
                        pinnedIps[i],
                        domain,
                        path,
                        fronted ? FRONTING_SNI : domain,
                        true,
                        WS_CONNECT_TIMEOUT_MS
                    );
                    if (ws != null) {
                        preferFronting = fronted;
                        lastRoute = fronted ? "WS-Front2" : "WS-Direct2";
                        lastError = "";
                        return ws;
                    }
                }
            }
        }

        // DNS fallback for unknown/test DCs
        String primaryDomain = domains.get(domains.size() - 1);
        RawWebSocket dnsWs = tryConnectWs(primaryDomain, primaryDomain, path, primaryDomain, true, WS_CONNECT_TIMEOUT_MS);
        if (dnsWs != null) {
            lastRoute = "WS-DNS";
            lastError = "";
            return dnsWs;
        }
        return null;
    }

    private static RawWebSocket connectCfProxy(int mappedDc, String path) {
        if (mappedDc < 1 || mappedDc > 5 || cfDomains.isEmpty()) {
            return null;
        }
        List<String> candidates = new ArrayList<>();
        String pref = preferredCfDomain;
        if (pref != null && !pref.isEmpty()) {
            candidates.add(pref);
        }
        List<String> pool = new ArrayList<>(cfDomains);
        Collections.shuffle(pool, RANDOM);
        for (String d : pool) {
            if (!d.equals(pref)) {
                candidates.add(d);
            }
            if (candidates.size() >= 6) {
                break;
            }
        }

        boolean tlsFirst = preferCfTls;
        for (int i = 0; i < candidates.size(); i++) {
            String base = candidates.get(i);
            String host = "kws" + mappedDc + "." + base;
            // Alternate TLS (443) and plain WS (80) on retries in case carrier throttles CF TLS
            boolean firstModeTls = (i == 0) ? tlsFirst : (i % 2 == 0 ? tlsFirst : !tlsFirst);
            RawWebSocket ws = tryConnectWs(host, host, path, host, firstModeTls, CF_CONNECT_TIMEOUT_MS);
            if (ws != null) {
                preferredCfDomain = base;
                preferCfTls = firstModeTls;
                cfConnections.incrementAndGet();
                lastRoute = firstModeTls ? "CF-TLS" : "CF-80";
                lastError = "";
                return ws;
            }
            if (i < 2) {
                boolean altTls = !firstModeTls;
                RawWebSocket wsAlt = tryConnectWs(host, host, path, host, altTls, CF_CONNECT_TIMEOUT_MS);
                if (wsAlt != null) {
                    preferredCfDomain = base;
                    preferCfTls = altTls;
                    cfConnections.incrementAndGet();
                    lastRoute = altTls ? "CF-TLS" : "CF-80";
                    lastError = "";
                    return wsAlt;
                }
            }
        }
        return null;
    }

    private static SSLSocketFactory getFrontingSocketFactory() {
        SSLSocketFactory cached = frontingSocketFactory;
        if (cached != null) {
            return cached;
        }
        synchronized (XtzWsProxy.class) {
            if (frontingSocketFactory != null) {
                return frontingSocketFactory;
            }
            try {
                TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
                tmf.init((KeyStore) null);
                X509TrustManager systemTm = null;
                for (TrustManager tm : tmf.getTrustManagers()) {
                    if (tm instanceof X509TrustManager) {
                        systemTm = (X509TrustManager) tm;
                        break;
                    }
                }
                final X509TrustManager delegate = systemTm;
                // Chain-validating TrustManager without SNI-vs-CN hostname mismatch check for SNI fronting
                X509TrustManager chainOnlyTm = new X509TrustManager() {
                    @Override
                    public void checkClientTrusted(X509Certificate[] chain, String authType) throws java.security.cert.CertificateException {
                        if (delegate != null) {
                            delegate.checkClientTrusted(chain, authType);
                        }
                    }

                    @Override
                    public void checkServerTrusted(X509Certificate[] chain, String authType) throws java.security.cert.CertificateException {
                        if (delegate != null) {
                            delegate.checkServerTrusted(chain, authType);
                        }
                    }

                    @Override
                    public X509Certificate[] getAcceptedIssuers() {
                        return delegate != null ? delegate.getAcceptedIssuers() : new X509Certificate[0];
                    }
                };
                SSLContext sc = SSLContext.getInstance("TLS");
                sc.init(null, new TrustManager[] { chainOnlyTm }, RANDOM);
                frontingSocketFactory = sc.getSocketFactory();
                return frontingSocketFactory;
            } catch (Throwable t) {
                return (SSLSocketFactory) SSLSocketFactory.getDefault();
            }
        }
    }

    private static RawWebSocket tryConnectWs(
        String connectHost,
        String domain,
        String path,
        String sni,
        boolean secure,
        int timeoutMs
    ) {
        Socket transport = null;
        try {
            Socket raw = new Socket();
            raw.setTcpNoDelay(true);
            raw.connect(new InetSocketAddress(connectHost, secure ? 443 : 80), timeoutMs);
            if (secure) {
                boolean fronted = sni != null && !sni.equalsIgnoreCase(domain);
                SSLSocketFactory factory = fronted
                    ? getFrontingSocketFactory()
                    : (SSLSocketFactory) SSLSocketFactory.getDefault();
                String sniHost = (sni != null && !sni.isEmpty()) ? sni : domain;
                SSLSocket ssl = (SSLSocket) factory.createSocket(raw, sniHost, 443, true);
                transport = ssl;
                ssl.setSoTimeout(timeoutMs);
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                    try {
                        SSLParameters params = ssl.getSSLParameters();
                        params.setServerNames(Collections.singletonList(new SNIHostName(sniHost)));
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                            params.setApplicationProtocols(new String[] { "http/1.1" });
                        }
                        ssl.setSSLParameters(params);
                    } catch (Throwable ignored) {
                    }
                }
                ssl.startHandshake();
            } else {
                transport = raw;
                transport.setSoTimeout(timeoutMs);
            }

            byte[] keyRaw = new byte[16];
            RANDOM.nextBytes(keyRaw);
            String wsKey = Base64.encodeToString(keyRaw, Base64.NO_WRAP);

            String req = "GET " + path + " HTTP/1.1\r\n"
                + "Host: " + domain + "\r\n"
                + "Upgrade: websocket\r\n"
                + "Connection: Upgrade\r\n"
                + "Sec-WebSocket-Key: " + wsKey + "\r\n"
                + "Sec-WebSocket-Version: 13\r\n"
                + "Sec-WebSocket-Protocol: binary\r\n\r\n";

            OutputStream out = transport.getOutputStream();
            out.write(req.getBytes(StandardCharsets.US_ASCII));
            out.flush();

            BufferedInputStream in = new BufferedInputStream(transport.getInputStream(), 16384);
            String statusLine = readHttpLine(in);
            if (statusLine == null || !statusLine.contains(" 101")) {
                lastError = statusLine != null ? statusLine : "ws empty";
                closeQuietly(transport);
                return null;
            }
            // Drain remaining HTTP headers until blank line
            while (true) {
                String line = readHttpLine(in);
                if (line == null || line.isEmpty()) {
                    break;
                }
            }
            transport.setSoTimeout(0);
            return new RawWebSocket(transport, in, out);
        } catch (Throwable t) {
            lastError = shortErr(t);
            closeQuietly(transport);
            return null;
        }
    }

    private static void startCfDomainRefreshOnce() {
        if (cfRefreshStarted) {
            return;
        }
        cfRefreshStarted = true;
        Thread t = new Thread(() -> {
            try {
                java.net.URL url = new java.net.URL(CFPROXY_DOMAINS_URL);
                java.net.HttpURLConnection conn = (java.net.HttpURLConnection) url.openConnection();
                conn.setConnectTimeout(6000);
                conn.setReadTimeout(6000);
                conn.setRequestProperty("User-Agent", "tg-ws-proxy");
                if (conn.getResponseCode() == 200) {
                    ByteArrayOutputStream baos = new ByteArrayOutputStream();
                    try (InputStream is = conn.getInputStream()) {
                        byte[] buf = new byte[4096];
                        int n;
                        while ((n = is.read(buf)) > 0 && baos.size() < 65536) {
                            baos.write(buf, 0, n);
                        }
                    }
                    String text = new String(baos.toByteArray(), StandardCharsets.UTF_8);
                    LinkedHashSet<String> fresh = new LinkedHashSet<>();
                    for (String line : text.split("\n")) {
                        String trimmed = line.trim();
                        if (trimmed.isEmpty() || trimmed.startsWith("#")) continue;
                        String decoded = decodeCfDomain(trimmed);
                        if (isValidDomain(decoded)) {
                            fresh.add(decoded);
                        }
                    }
                    if (fresh.size() >= 3) {
                        cfDomains.clear();
                        cfDomains.addAll(fresh);
                    }
                }
                conn.disconnect();
            } catch (Throwable ignored) {
            }
        }, "XtzWsProxy-cf-refresh");
        t.setDaemon(true);
        t.start();
    }

    private static String decodeCfDomain(String s) {
        if (s == null || !s.endsWith(".com")) {
            return s != null ? s : "";
        }
        String p = s.substring(0, s.length() - 4);
        int n = 0;
        for (int i = 0; i < p.length(); i++) {
            char c = p.charAt(i);
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
                n++;
            }
        }
        StringBuilder sb = new StringBuilder(p.length() + 6);
        for (int i = 0; i < p.length(); i++) {
            char c = p.charAt(i);
            if (c >= 'a' && c <= 'z') {
                sb.append((char) ('a' + ((c - 'a' - n) % 26 + 26) % 26));
            } else if (c >= 'A' && c <= 'Z') {
                sb.append((char) ('A' + ((c - 'A' - n) % 26 + 26) % 26));
            } else {
                sb.append(c);
            }
        }
        sb.append(".co.uk");
        return sb.toString().toLowerCase(Locale.US);
    }

    private static boolean isValidDomain(String d) {
        if (d == null || d.length() < 4 || d.length() > 253) return false;
        if (d.startsWith(".") || d.endsWith(".")) return false;
        return d.indexOf('.') > 0;
    }

    private static String shortErr(Throwable t) {
        if (t == null) return "";
        String cls = t.getClass().getSimpleName();
        String msg = t.getMessage();
        if (msg == null || msg.isEmpty()) {
            return cls;
        }
        if (msg.length() > 42) {
            msg = msg.substring(0, 42);
        }
        return cls + ": " + msg;
    }

    private static void bridgeWebSocket(
        Socket client,
        InputStream clientIn,
        OutputStream clientOut,
        RawWebSocket ws,
        CryptoCtx ctx,
        int protoInt
    ) {
        final MsgSplitter splitter = new MsgSplitter(protoInt);
        Thread downThread = new Thread(() -> {
            try {
                while (running) {
                    byte[] payload = ws.readBinary();
                    if (payload == null) {
                        break;
                    }
                    if (payload.length == 0) {
                        continue;
                    }
                    byte[] plain = ctx.tgDec.update(payload);
                    if (plain == null || plain.length == 0) {
                        continue;
                    }
                    byte[] enc = ctx.cltEnc.update(plain);
                    if (enc != null && enc.length > 0) {
                        clientOut.write(enc);
                        clientOut.flush();
                    }
                }
            } catch (Throwable ignored) {
            } finally {
                closeQuietly(client);
                ws.closeQuietly();
            }
        }, "XtzWsProxy-down");
        downThread.setDaemon(true);
        downThread.start();

        byte[] buf = new byte[32768];
        try {
            while (running) {
                int n = clientIn.read(buf);
                if (n <= 0) {
                    break;
                }
                byte[] chunk = Arrays.copyOf(buf, n);
                byte[] plain = ctx.cltDec.update(chunk);
                if (plain == null || plain.length == 0) {
                    continue;
                }
                byte[] tgCipher = ctx.tgEnc.update(plain);
                if (tgCipher == null || tgCipher.length == 0) {
                    continue;
                }
                List<byte[]> packets = splitter.split(tgCipher, plain);
                for (byte[] pkt : packets) {
                    ws.sendBinary(pkt);
                }
            }
        } catch (Throwable ignored) {
        } finally {
            ws.closeQuietly();
            closeQuietly(client);
        }
    }

    private static void bridgeTcpFallback(
        Socket client,
        InputStream clientIn,
        OutputStream clientOut,
        String host,
        int port,
        byte[] relayInit,
        CryptoCtx ctx
    ) {
        Socket upstream = new Socket();
        try {
            upstream.setTcpNoDelay(true);
            upstream.connect(new InetSocketAddress(host, port), TCP_FALLBACK_TIMEOUT_MS);
            InputStream upIn = new BufferedInputStream(upstream.getInputStream(), 16384);
            OutputStream upOut = upstream.getOutputStream();
            upOut.write(relayInit);
            upOut.flush();

            Thread down = new Thread(() -> {
                byte[] b = new byte[32768];
                try {
                    while (running) {
                        int n = upIn.read(b);
                        if (n <= 0) break;
                        byte[] plain = ctx.tgDec.update(b, 0, n);
                        if (plain == null || plain.length == 0) continue;
                        byte[] enc = ctx.cltEnc.update(plain);
                        if (enc != null && enc.length > 0) {
                            clientOut.write(enc);
                            clientOut.flush();
                        }
                    }
                } catch (Throwable ignored) {
                } finally {
                    closeQuietly(client);
                    closeQuietly(upstream);
                }
            }, "XtzWsProxy-tcpdown");
            down.setDaemon(true);
            down.start();

            byte[] b = new byte[32768];
            while (running) {
                int n = clientIn.read(b);
                if (n <= 0) break;
                byte[] plain = ctx.cltDec.update(b, 0, n);
                if (plain == null || plain.length == 0) continue;
                byte[] enc = ctx.tgEnc.update(plain);
                if (enc != null && enc.length > 0) {
                    upOut.write(enc);
                    upOut.flush();
                }
            }
        } catch (Throwable t) {
            lastError = shortErr(t);
        } finally {
            closeQuietly(upstream);
            closeQuietly(client);
        }
    }

    private static final class MsgSplitter {
        private final int proto;
        private final ByteArrayOutputStream cipherBuf = new ByteArrayOutputStream();
        private final ByteArrayOutputStream plainBuf = new ByteArrayOutputStream();
        private boolean disabled = false;

        MsgSplitter(int proto) {
            this.proto = proto;
        }

        List<byte[]> split(byte[] cipher, byte[] plain) {
            if (cipher == null || cipher.length == 0) {
                return Collections.emptyList();
            }
            if (disabled) {
                return Collections.singletonList(cipher);
            }
            cipherBuf.write(cipher, 0, cipher.length);
            plainBuf.write(plain, 0, plain.length);

            byte[] cBytes = cipherBuf.toByteArray();
            byte[] pBytes = plainBuf.toByteArray();
            int len = cBytes.length;
            int offset = 0;
            List<byte[]> out = new ArrayList<>();

            while (offset < len) {
                int pktLen = nextPacketLen(pBytes, offset, len - offset);
                if (pktLen < 0) {
                    break;
                }
                if (pktLen == 0) {
                    byte[] rest = new byte[len - offset];
                    System.arraycopy(cBytes, offset, rest, 0, rest.length);
                    out.add(rest);
                    offset = len;
                    disabled = true;
                    break;
                }
                byte[] pkt = new byte[pktLen];
                System.arraycopy(cBytes, offset, pkt, 0, pktLen);
                out.add(pkt);
                offset += pktLen;
            }

            if (offset > 0) {
                cipherBuf.reset();
                plainBuf.reset();
                if (offset < len) {
                    cipherBuf.write(cBytes, offset, len - offset);
                    plainBuf.write(pBytes, offset, len - offset);
                }
            }
            return out;
        }

        private int nextPacketLen(byte[] p, int offset, int avail) {
            if (avail <= 0) return -1;
            if (proto == PROTO_ABRIDGED) {
                int first = p[offset] & 0xFF;
                int payloadLen;
                int headerLen;
                if (first == 0x7F || first == 0xFF) {
                    if (avail < 4) return -1;
                    payloadLen = ((p[offset + 1] & 0xFF)
                        | ((p[offset + 2] & 0xFF) << 8)
                        | ((p[offset + 3] & 0xFF) << 16)) * 4;
                    headerLen = 4;
                } else {
                    payloadLen = (first & 0x7F) * 4;
                    headerLen = 1;
                }
                if (payloadLen <= 0) return 0;
                int total = headerLen + payloadLen;
                return avail >= total ? total : -1;
            } else if (proto == PROTO_INTERMEDIATE || proto == PROTO_PADDED_INTERMEDIATE) {
                if (avail < 4) return -1;
                int payloadLen = ((p[offset] & 0xFF)
                    | ((p[offset + 1] & 0xFF) << 8)
                    | ((p[offset + 2] & 0xFF) << 16)
                    | ((p[offset + 3] & 0xFF) << 24)) & 0x7FFFFFFF;
                if (payloadLen <= 0 || payloadLen > 16 * 1024 * 1024) return 0;
                int total = 4 + payloadLen;
                return avail >= total ? total : -1;
            }
            return 0;
        }
    }

    private static final class RawWebSocket {
        private final Socket socket;
        private final DataInputStream in;
        private final OutputStream out;
        private final Object writeLock = new Object();
        private final ByteArrayOutputStream frag = new ByteArrayOutputStream();

        RawWebSocket(Socket socket, InputStream in, OutputStream out) {
            this.socket = socket;
            this.in = new DataInputStream(in);
            this.out = out;
        }

        void sendBinary(byte[] data) throws IOException {
            sendFrame(0x2, data);
        }

        private void sendFrame(int opcode, byte[] data) throws IOException {
            byte[] mask = new byte[4];
            RANDOM.nextBytes(mask);
            int len = data.length;

            ByteArrayOutputStream header = new ByteArrayOutputStream(14);
            header.write(0x80 | (opcode & 0x0F));
            if (len < 126) {
                header.write(0x80 | len);
            } else if (len < 65536) {
                header.write(0x80 | 126);
                header.write((len >> 8) & 0xFF);
                header.write(len & 0xFF);
            } else {
                header.write(0x80 | 127);
                long l = len;
                for (int i = 7; i >= 0; i--) {
                    header.write((int) ((l >> (i * 8)) & 0xFF));
                }
            }
            header.write(mask);

            byte[] masked = new byte[len];
            for (int i = 0; i < len; i++) {
                masked[i] = (byte) (data[i] ^ mask[i & 3]);
            }

            synchronized (writeLock) {
                out.write(header.toByteArray());
                if (len > 0) {
                    out.write(masked);
                }
                out.flush();
            }
        }

        byte[] readBinary() throws IOException {
            while (true) {
                int b0 = in.read();
                if (b0 < 0) return null;
                int b1 = in.read();
                if (b1 < 0) return null;

                boolean fin = (b0 & 0x80) != 0;
                int opcode = b0 & 0x0F;
                boolean masked = (b1 & 0x80) != 0;
                long len = b1 & 0x7F;
                if (len == 126) {
                    len = in.readUnsignedShort();
                } else if (len == 127) {
                    len = in.readLong();
                }
                if (len < 0 || len > 16 * 1024 * 1024) {
                    throw new IOException("WS frame too large: " + len);
                }
                byte[] maskKey = null;
                if (masked) {
                    maskKey = new byte[4];
                    in.readFully(maskKey);
                }
                byte[] payload = new byte[(int) len];
                if (len > 0) {
                    in.readFully(payload);
                    if (maskKey != null) {
                        for (int i = 0; i < payload.length; i++) {
                            payload[i] ^= maskKey[i & 3];
                        }
                    }
                }

                if (opcode == 0x8) {
                    return null;
                } else if (opcode == 0x9) {
                    sendFrame(0xA, payload);
                } else if (opcode == 0xA) {
                    continue;
                } else if (opcode == 0x0 || opcode == 0x1 || opcode == 0x2) {
                    if (fin && frag.size() == 0) {
                        return payload;
                    }
                    frag.write(payload);
                    if (frag.size() > 16 * 1024 * 1024) {
                        throw new IOException("WS fragmented message too large");
                    }
                    if (fin) {
                        byte[] complete = frag.toByteArray();
                        frag.reset();
                        return complete;
                    }
                }
            }
        }

        void closeQuietly() {
            XtzWsProxy.closeQuietly(socket);
        }
    }

    private static String readHttpLine(InputStream in) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream(128);
        while (true) {
            int b = in.read();
            if (b < 0) {
                return baos.size() == 0 ? null : baos.toString("ISO-8859-1");
            }
            if (b == '\n') {
                byte[] arr = baos.toByteArray();
                int end = (arr.length > 0 && arr[arr.length - 1] == '\r') ? arr.length - 1 : arr.length;
                return new String(arr, 0, end, StandardCharsets.ISO_8859_1);
            }
            baos.write(b);
            if (baos.size() > 8192) {
                throw new IOException("HTTP header line too long");
            }
        }
    }

    private static byte[] readExact(InputStream in, int len) throws IOException {
        byte[] buf = new byte[len];
        int off = 0;
        while (off < len) {
            int n = in.read(buf, off, len - off);
            if (n < 0) throw new EOFException();
            off += n;
        }
        return buf;
    }

    private static Cipher newAesCtr(byte[] key, byte[] iv) throws Exception {
        Cipher c = Cipher.getInstance("AES/CTR/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));
        return c;
    }

    private static byte[] sha256Concat(byte[] a, byte[] b) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        md.update(a);
        md.update(b);
        return md.digest();
    }

    private static byte[] reverse(byte[] src) {
        byte[] out = new byte[src.length];
        for (int i = 0; i < src.length; i++) {
            out[i] = src[src.length - 1 - i];
        }
        return out;
    }

    private static byte[] hexToBytes(String hex) {
        int len = hex.length();
        byte[] out = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            out[i / 2] = (byte) ((Character.digit(hex.charAt(i), 16) << 4)
                + Character.digit(hex.charAt(i + 1), 16));
        }
        return out;
    }

    private static void closeQuietly(Socket s) {
        if (s != null) {
            try {
                s.close();
            } catch (Throwable ignored) {
            }
        }
    }
}
