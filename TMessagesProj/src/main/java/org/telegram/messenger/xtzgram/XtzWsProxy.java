package org.telegram.messenger.xtzgram;

import android.content.SharedPreferences;
import android.os.Build;
import android.util.Base64;

import org.telegram.messenger.FileLog;
import org.telegram.messenger.MessagesController;
import org.telegram.messenger.NotificationCenter;
import org.telegram.messenger.SharedConfig;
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
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * Native in-process Telegram MTProxy-to-WebSocket bridge (Flowseal/tg-ws-proxy protocol).
 * Listens on 127.0.0.1:<port> with a local dd-secret, extracts target DC from the 64-byte
 * obfuscated2 handshake, splits MTProto transport frames, and tunnels over TLS WebSocket
 * to wss://kws{dc}[-1].web.telegram.org/apiws with automatic direct TCP fallback.
 */
public final class XtzWsProxy {

    private static final int DEFAULT_PORT = 1443;
    private static final int PORT_ATTEMPTS = 20;
    private static final int CONNECT_TIMEOUT_MS = 10000;
    private static final int SOCKET_BUFFER_SIZE = 128 * 1024;

    private static final int PROTO_ABRIDGED = 0xEFEFEFEF;
    private static final int PROTO_INTERMEDIATE = 0xEEEEEEEE;
    private static final int PROTO_PADDED_INTERMEDIATE = 0xDDDDDDDD;

    private static final byte[] ZERO_64 = new byte[64];

    private static final Map<Integer, String> DC_WS_IPS = new HashMap<>();
    private static final Map<Integer, String> DC_FALLBACK_IPS = new HashMap<>();
    private static final Map<Integer, String> DC_TEST_IPS = new HashMap<>();

    static {
        DC_WS_IPS.put(2, "149.154.167.220");
        DC_WS_IPS.put(4, "149.154.167.220");
        DC_WS_IPS.put(203, "149.154.167.220");

        DC_FALLBACK_IPS.put(1, "149.154.175.50");
        DC_FALLBACK_IPS.put(2, "149.154.167.51");
        DC_FALLBACK_IPS.put(3, "149.154.175.100");
        DC_FALLBACK_IPS.put(4, "149.154.167.91");
        DC_FALLBACK_IPS.put(5, "149.154.171.5");
        DC_FALLBACK_IPS.put(203, "91.105.192.100");

        DC_TEST_IPS.put(1, "149.154.175.10");
        DC_TEST_IPS.put(2, "149.154.167.40");
        DC_TEST_IPS.put(3, "149.154.175.117");
    }

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Object LOCK = new Object();

    private static volatile boolean running = false;
    private static volatile int boundPort = 0;
    private static volatile String activeSecretHex = "";
    private static volatile ServerSocket serverSocket;
    private static volatile ExecutorService executor;

    private static final AtomicInteger activeConnections = new AtomicInteger(0);
    private static final AtomicInteger wsConnections = new AtomicInteger(0);
    private static final AtomicInteger fallbackConnections = new AtomicInteger(0);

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
            return ru ? "Выключен" : "Stopped";
        }
        return String.format(
            Locale.US,
            ru ? "127.0.0.1:%d • активных: %d • WS: %d" : "127.0.0.1:%d • active: %d • WS: %d",
            boundPort,
            activeConnections.get(),
            wsConnections.get()
        );
    }

    public static void syncWithConfig() {
        if (XtzConfig.isWsProxyEnabled()) {
            startAndApplyProxy();
        } else {
            stopAndDisableProxy();
        }
    }

    public static void restart() {
        stopInternal();
        if (XtzConfig.isWsProxyEnabled()) {
            startAndApplyProxy();
        }
    }

    public static void startAndApplyProxy() {
        synchronized (LOCK) {
            if (running && serverSocket != null && !serverSocket.isClosed()) {
                applyTelegramProxy(boundPort, activeSecretHex);
                return;
            }
            String secretHex = XtzConfig.getOrCreateWsProxySecret();
            byte[] secretBytes = hexToBytes(secretHex);
            int preferredPort = XtzConfig.getWsProxyPort();
            if (preferredPort < 1024 || preferredPort > 65000) {
                preferredPort = DEFAULT_PORT;
            }

            ServerSocket ss = null;
            int chosenPort = preferredPort;
            for (int i = 0; i < PORT_ATTEMPTS; i++) {
                int candidate = preferredPort + i;
                try {
                    ServerSocket s = new ServerSocket();
                    s.setReuseAddress(true);
                    s.bind(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), candidate), 64);
                    ss = s;
                    chosenPort = candidate;
                    break;
                } catch (IOException ignored) {
                }
            }
            if (ss == null) {
                try {
                    ServerSocket s = new ServerSocket();
                    s.setReuseAddress(true);
                    s.bind(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 64);
                    ss = s;
                    chosenPort = s.getLocalPort();
                } catch (IOException e) {
                    FileLog.e("XtzWsProxy: failed to bind local socket", e);
                    return;
                }
            }

            serverSocket = ss;
            boundPort = chosenPort;
            activeSecretHex = secretHex;
            XtzConfig.setWsProxyPort(chosenPort);
            running = true;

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

            applyTelegramProxy(chosenPort, secretHex);
        }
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
            NotificationCenter.getGlobalInstance().postNotificationName(NotificationCenter.proxySettingsChanged);
        } catch (Throwable t) {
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
        activeConnections.incrementAndGet();
        try {
            client.setSoTimeout(CONNECT_TIMEOUT_MS);
            InputStream clientIn = new BufferedInputStream(client.getInputStream(), 16384);
            OutputStream clientOut = client.getOutputStream();

            byte[] handshake = readExact(clientIn, 64);
            client.setSoTimeout(0);

            HandshakeResult hr = parseClientHandshake(handshake, secretBytes);
            if (hr == null) {
                return;
            }

            int dc = hr.dcId;
            boolean isTest = false;
            if (dc >= 10000) {
                isTest = true;
                dc -= 10000;
            }
            if (dc <= 0 || dc > 250) {
                return;
            }

            int dcIdx = hr.isMedia ? -dc : dc;
            byte[] relayInit = generateRelayInit(hr.protoTag, dcIdx);
            CryptoCtx ctx = buildCryptoCtx(hr.decPrekeyAndIv, secretBytes, relayInit);

            RawWebSocket ws = connectWebSocket(dc, hr.isMedia, isTest);
            if (ws != null) {
                wsConnections.incrementAndGet();
                try {
                    ws.sendBinary(relayInit);
                    bridgeWebSocket(client, clientIn, clientOut, ws, ctx, hr.protoInt, pool);
                } finally {
                    ws.closeQuietly();
                }
                return;
            }

            // Direct TCP fallback when WS is unavailable
            String fallbackIp = isTest ? DC_TEST_IPS.get(dc) : DC_FALLBACK_IPS.get(dc);
            if (fallbackIp != null) {
                fallbackConnections.incrementAndGet();
                bridgeTcpFallback(client, clientIn, clientOut, fallbackIp, 443, relayInit, ctx, pool);
            }
        } catch (Throwable ignored) {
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

    private static RawWebSocket connectWebSocket(int dc, boolean isMedia, boolean isTest) {
        String path = isTest ? "/apiws_test" : "/apiws";
        List<String> domains = wsDomains(dc, isMedia);
        String pinnedIp = isTest ? null : DC_WS_IPS.get(dc);

        for (String domain : domains) {
            if (pinnedIp != null) {
                RawWebSocket ws = tryConnectWs(pinnedIp, domain, path);
                if (ws != null) {
                    return ws;
                }
            }
            RawWebSocket ws = tryConnectWs(domain, domain, path);
            if (ws != null) {
                return ws;
            }
        }
        return null;
    }

    private static RawWebSocket tryConnectWs(String connectHost, String domain, String path) {
        SSLSocket ssl = null;
        try {
            SSLSocketFactory factory = (SSLSocketFactory) SSLSocketFactory.getDefault();
            Socket raw = new Socket();
            raw.setTcpNoDelay(true);
            raw.connect(new InetSocketAddress(connectHost, 443), CONNECT_TIMEOUT_MS);
            ssl = (SSLSocket) factory.createSocket(raw, domain, 443, true);
            ssl.setSoTimeout(CONNECT_TIMEOUT_MS);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                SSLParameters params = ssl.getSSLParameters();
                params.setServerNames(Collections.singletonList(new SNIHostName(domain)));
                ssl.setSSLParameters(params);
            }
            ssl.startHandshake();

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

            OutputStream out = ssl.getOutputStream();
            out.write(req.getBytes(StandardCharsets.US_ASCII));
            out.flush();

            BufferedInputStream in = new BufferedInputStream(ssl.getInputStream(), 16384);
            String statusLine = readHttpLine(in);
            if (statusLine == null || !statusLine.contains(" 101")) {
                closeQuietly(ssl);
                return null;
            }
            // Drain remaining HTTP headers until blank line
            while (true) {
                String line = readHttpLine(in);
                if (line == null || line.isEmpty()) {
                    break;
                }
            }
            ssl.setSoTimeout(0);
            return new RawWebSocket(ssl, in, out);
        } catch (Throwable ignored) {
            closeQuietly(ssl);
            return null;
        }
    }

    private static void bridgeWebSocket(
        Socket client,
        InputStream clientIn,
        OutputStream clientOut,
        RawWebSocket ws,
        CryptoCtx ctx,
        int protoInt,
        ExecutorService pool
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
                byte[] chunk = new byte[n];
                System.arraycopy(buf, 0, chunk, 0, n);
                byte[] plain = ctx.cltDec.update(chunk);
                byte[] tgCipher = ctx.tgEnc.update(plain);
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
        CryptoCtx ctx,
        ExecutorService pool
    ) {
        Socket upstream = new Socket();
        try {
            upstream.setTcpNoDelay(true);
            upstream.connect(new InetSocketAddress(host, port), CONNECT_TIMEOUT_MS);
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
                        byte[] enc = ctx.cltEnc.update(plain);
                        clientOut.write(enc);
                        clientOut.flush();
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
                byte[] enc = ctx.tgEnc.update(plain);
                upOut.write(enc);
                upOut.flush();
            }
        } catch (Throwable ignored) {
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
        int prev = -1;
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
            prev = b;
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
