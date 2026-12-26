package org.telegram.messenger.xtzgram;

import android.content.SharedPreferences;
import android.os.Build;
import android.os.Looper;
import android.os.SystemClock;
import android.util.Base64;

import org.telegram.messenger.AndroidUtilities;
import org.telegram.messenger.ApplicationLoader;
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
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.SynchronousQueue;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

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
 * Native in-process Telegram MTProxy-to-WebSocket bridge (Flowseal/tg-ws-proxy v2 protocol).
 * Listens on 127.0.0.1:<port> with a local dd-secret, extracts target DC from the 64-byte
 * obfuscated2 handshake, splits MTProto transport frames, and tunnels over:
 *   1. Pre-warmed per-DC WebSocket connection pool (0ms pickup)
 *   2. Parallel Happy Eyeballs racing across:
 *        - Tier 1: Direct & SNI-fronted (sprinthost.ru, CA-chain-only verify) TLS WS to Telegram kws{dc} edge IPs
 *        - Tier 2: Cloudflare-proxied WebSocket mirrors (TLS:443 & HTTP:80, always kws{dc}.<domain>)
 *        - Tier 3: DNS direct WS & Direct TCP:443 fallback
 *   3. Per-DC route health memory & 30s failure cooldowns
 *   4. Android foreground/background & Wi-Fi<->Cellular transition recovery
 *
 * Protocol invariants verified by live testing:
 *   - NEVER send client-initiated WS OP_PING (0x9), unsolicited OP_PONG (0xA), or 0-byte OP_BINARY (0x2).
 *   - Reply OP_PONG (0xA) to server OP_PING (0x9), echo OP_CLOSE (0x8), and flush MsgSplitter on EOF.
 *   - Fronted TLS uses CA-chain-only validation (Telegram IP-default certs vary by edge IP).
 *   - CF mirrors ALWAYS connect to kws{dc}.<domain> (never kws{dc}-1.<domain>, even for media).
 */
public final class XtzWsProxy {

    private static final int DEFAULT_PORT = 1443;
    private static final int PORT_ATTEMPTS = 20;
    private static final int CLIENT_HANDSHAKE_TIMEOUT_MS = 10_000;
    private static final int WS_CONNECT_TIMEOUT_MS = 3_500;
    private static final int CF_CONNECT_TIMEOUT_MS = 3_500;
    private static final int TCP_FALLBACK_TIMEOUT_MS = 4_000;
    private static final int RACE_STAGGER_MS = 180;
    private static final int RACE_WAVE1_BUDGET_MS = 3_800;
    private static final int RACE_WAVE2_BUDGET_MS = 3_500;
    private static final long ROUTE_COOLDOWN_MS = 30_000L;
    private static final long DNS_CACHE_TTL_MS = 5 * 60 * 1000L;

    // Pre-warmed WS pool constants
    private static final int POOL_TARGET_PER_BUCKET = 2;
    private static final int POOL_MAX_PER_BUCKET = 3;
    private static final int POOL_MAX_ACTIVE_BUCKETS = 6;
    private static final long POOL_MAX_AGE_MS = 75_000L;
    private static final long POOL_FOREGROUND_MAX_AGE_MS = 25_000L;
    private static final long POOL_SWEEP_INTERVAL_MS = 10_000L;
    private static final long POOL_REFILL_BASE_BACKOFF_MS = 1_000L;
    private static final long POOL_REFILL_MAX_BACKOFF_MS = 60_000L;

    // Active bridge watchdog constants (NO client WS OP_PING!)
    private static final int BRIDGE_SO_TIMEOUT_MS = 15_000;
    private static final long STALLED_WRITE_TIMEOUT_MS = 30_000L;
    private static final long ABSOLUTE_IDLE_TIMEOUT_MS = 20L * 60L * 1000L;

    private static final int SOCKET_BUFFER_SIZE = 128 * 1024;
    private static final int MAX_BRIDGE_THREADS = 128;
    private static final int MAX_RACER_THREADS = 32;
    private static final long PROXY_ERROR_RECOVERY_MIN_INTERVAL_MS = 5_000L;
    private static final long NETWORK_CHANGE_DEBOUNCE_MS = 300L;

    private static final String FRONTING_SNI = "sprinthost.ru";
    private static final String CFPROXY_DOMAINS_URL =
        "https://raw.githubusercontent.com/Flowseal/tg-ws-proxy/main/.github/cfproxy-domains.txt";

    private static final int PROTO_ABRIDGED = 0xEFEFEFEF;
    private static final int PROTO_INTERMEDIATE = 0xEEEEEEEE;
    private static final int PROTO_PADDED_INTERMEDIATE = 0xDDDDDDDD;

    private static final byte[] ZERO_64 = new byte[64];
    private static final byte[] LOOPBACK_BYTES = new byte[] { 127, 0, 0, 1 };
    private static final byte[] READ_TIMEOUT_SENTINEL = new byte[0];
    private static final RaceResult RACE_CANCELLED = new RaceResult(null, null);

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
    private static final AtomicBoolean cfRefreshStarted = new AtomicBoolean(false);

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
    private static volatile boolean inBackground = false;
    private static volatile int boundPort = 0;
    private static volatile String activeSecretHex = "";
    private static volatile ServerSocket serverSocket;
    private static volatile ExecutorService sessionExecutor;
    private static volatile ExecutorService racerExecutor;
    private static volatile ScheduledExecutorService maintenanceScheduler;
    private static final AtomicLong networkGeneration = new AtomicLong(1);
    private static final AtomicLong lastProxyErrorRecoveryMs = new AtomicLong(0);
    private static final AtomicLong lastNetworkEventMs = new AtomicLong(0);
    private static final AtomicInteger lastNetworkOnlineState = new AtomicInteger(-1);

    // Per-DC adaptive routing state & cooldowns (no global cross-DC poisoning!)
    private static final ConcurrentHashMap<Integer, DcRouteState> dcRouteStates = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, Long> cfDomainCooldownMs = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, CachedDns> dnsCache = new ConcurrentHashMap<>();

    // Pre-warmed WS pool & active socket/session tracking
    private static final ConcurrentHashMap<Integer, PoolBucket> wsPool = new ConcurrentHashMap<>();
    private static final Set<Socket> trackedSockets = Collections.newSetFromMap(new ConcurrentHashMap<>());
    private static final Set<ActiveSession> activeSessions = Collections.newSetFromMap(new ConcurrentHashMap<>());

    // Status telemetry
    private static volatile String lastRoute = "";
    private static volatile String lastError = "";
    private static final AtomicInteger totalConnections = new AtomicInteger(0);
    private static final AtomicInteger activeConnections = new AtomicInteger(0);
    private static final AtomicInteger wsConnections = new AtomicInteger(0);
    private static final AtomicInteger cfConnections = new AtomicInteger(0);
    private static final AtomicInteger fallbackConnections = new AtomicInteger(0);
    private static final AtomicInteger poolHits = new AtomicInteger(0);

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

    public static int getPooledCount() {
        int total = 0;
        for (PoolBucket bucket : wsPool.values()) {
            total += bucket.size();
        }
        return total;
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
        int pooled = getPooledCount();
        StringBuilder sb = new StringBuilder();
        sb.append(String.format(
            Locale.US,
            ru ? "127.0.0.1:%d • акт: %d • пул: %d • WS: %d" : "127.0.0.1:%d • act: %d • pool: %d • WS: %d",
            boundPort,
            activeConnections.get(),
            pooled,
            wsConnections.get()
        ));
        if (cfConnections.get() > 0) {
            sb.append(" • CF: ").append(cfConnections.get());
        }
        String route = lastRoute;
        String err = lastError;
        if (route != null && !route.isEmpty()) {
            sb.append(" [").append(route).append("]");
        } else if (err != null && !err.isEmpty() && wsConnections.get() == 0) {
            sb.append(" • ").append(err);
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
            dcRouteStates.clear();
            cfDomainCooldownMs.clear();
            dnsCache.clear();
            lastRoute = "";
            lastError = "";
        }
        if (XtzConfig.isWsProxyEnabled()) {
            startAndApplyProxy();
        }
    }

    /**
     * Called by ApplicationLoader ForegroundDetector when app returns to foreground.
     */
    public static void onAppForeground() {
        inBackground = false;
        if (ApplicationLoader.applicationContext == null || !XtzConfig.isWsProxyEnabled()) {
            return;
        }
        ScheduledExecutorService sched = maintenanceScheduler;
        Runnable task = () -> {
            if (!XtzConfig.isWsProxyEnabled()) {
                return;
            }
            boolean restarted = false;
            synchronized (LOCK) {
                if (!running || serverSocket == null || serverSocket.isClosed() || boundPort <= 0) {
                    restarted = startServerOnly();
                }
            }
            purgeStalePoolEntries(POOL_FOREGROUND_MAX_AGE_MS);
            if (running) {
                prewarmDefaultBuckets();
            }
            final int port = boundPort;
            final String secret = activeSecretHex;
            final boolean needKick = restarted;
            if (running && port > 0 && secret != null && !secret.isEmpty()) {
                AndroidUtilities.runOnUIThread(() -> {
                    if (!XtzConfig.isWsProxyEnabled() || !running) {
                        return;
                    }
                    boolean needApply = needKick || !isCurrentProxyMatching(port, secret);
                    if (needApply) {
                        applyTelegramProxy(port, secret);
                    }
                });
            }
        };
        if (sched != null && !sched.isShutdown()) {
            try {
                sched.execute(task);
                return;
            } catch (RejectedExecutionException ignored) {
            }
        }
        Thread t = new Thread(task, "XtzWsProxy-fg");
        t.setDaemon(true);
        t.start();
    }

    /**
     * Called by ApplicationLoader ForegroundDetector when app goes to background.
     */
    public static void onAppBackground() {
        inBackground = true;
    }

    /**
     * Called by ApplicationLoader when OS network connectivity or interface changes (Wi-Fi <-> LTE).
     *
     * @param isOnline        whether network is currently available
     * @param interfaceSwitch true when the active OS network interface/handle genuinely changed
     */
    public static void onNetworkChanged(boolean isOnline, boolean interfaceSwitch) {
        if (ApplicationLoader.applicationContext == null || !XtzConfig.isWsProxyEnabled()) {
            return;
        }
        long now = SystemClock.elapsedRealtime();
        int onlineInt = isOnline ? 1 : 0;
        int prevOnline = lastNetworkOnlineState.getAndSet(onlineInt);
        long prevMs = lastNetworkEventMs.get();
        if (!interfaceSwitch && onlineInt == prevOnline && (now - prevMs) < NETWORK_CHANGE_DEBOUNCE_MS) {
            return;
        }
        lastNetworkEventMs.set(now);

        networkGeneration.incrementAndGet();
        List<RawWebSocket> stalePooled = detachPoolAll();
        dcRouteStates.clear();
        cfDomainCooldownMs.clear();
        dnsCache.clear();

        List<ActiveSession> staleSessions = interfaceSwitch ? detachAllActiveSessions() : Collections.emptyList();
        closeDetachedOffMainThread(stalePooled, staleSessions, Collections.emptyList());

        if (!isOnline) {
            return;
        }

        ScheduledExecutorService sched = maintenanceScheduler;
        Runnable task = () -> {
            if (!XtzConfig.isWsProxyEnabled()) {
                return;
            }
            synchronized (LOCK) {
                if (!running || serverSocket == null || serverSocket.isClosed() || boundPort <= 0) {
                    startServerOnly();
                }
            }
            if (running && !inBackground) {
                prewarmDefaultBuckets();
            }
        };
        if (sched != null && !sched.isShutdown()) {
            try {
                sched.execute(task);
                return;
            } catch (RejectedExecutionException ignored) {
            }
        }
        Thread t = new Thread(task, "XtzWsProxy-net");
        t.setDaemon(true);
        t.start();
    }

    /**
     * Called when tgnet reports a proxy error (-444) while our internal WS-Proxy is active.
     * Instead of silently disabling WS-Proxy, flush stale routes/pool and nudge reconnect.
     */
    public static void onProxyErrorRecovery() {
        if (!XtzConfig.isWsProxyEnabled()) {
            return;
        }
        long now = SystemClock.elapsedRealtime();
        long prev = lastProxyErrorRecoveryMs.get();
        if (now - prev < PROXY_ERROR_RECOVERY_MIN_INTERVAL_MS) {
            return;
        }
        if (!lastProxyErrorRecoveryMs.compareAndSet(prev, now)) {
            return;
        }
        Runnable task = () -> {
            if (!XtzConfig.isWsProxyEnabled()) {
                return;
            }
            networkGeneration.incrementAndGet();
            drainPoolAll();
            dcRouteStates.clear();
            cfDomainCooldownMs.clear();
            boolean alive;
            synchronized (LOCK) {
                alive = running && serverSocket != null && !serverSocket.isClosed() && boundPort > 0;
                if (!alive) {
                    alive = startServerOnly();
                }
            }
            if (alive) {
                prewarmDefaultBuckets();
                final int port = boundPort;
                final String secret = activeSecretHex;
                AndroidUtilities.runOnUIThread(() -> {
                    if (XtzConfig.isWsProxyEnabled() && running && port > 0 && secret != null && !secret.isEmpty()) {
                        if (!isCurrentProxyMatching(port, secret)) {
                            applyTelegramProxy(port, secret);
                        } else {
                            kickAllConnectionsManagers();
                        }
                    }
                });
            }
        };
        ScheduledExecutorService sched = maintenanceScheduler;
        if (sched != null && !sched.isShutdown()) {
            try {
                sched.execute(task);
                return;
            } catch (RejectedExecutionException ignored) {
            }
        }
        Thread t = new Thread(task, "XtzWsProxy-recover");
        t.setDaemon(true);
        t.start();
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

            ThreadPoolExecutor ioPool = new ThreadPoolExecutor(
                8,
                MAX_BRIDGE_THREADS,
                30L,
                TimeUnit.SECONDS,
                new SynchronousQueue<>(),
                daemonThreadFactory("XtzWsProxy-io")
            );
            ioPool.allowCoreThreadTimeOut(true);
            sessionExecutor = ioPool;

            ThreadPoolExecutor racePool = new ThreadPoolExecutor(
                4,
                MAX_RACER_THREADS,
                30L,
                TimeUnit.SECONDS,
                new SynchronousQueue<>(),
                daemonThreadFactory("XtzWsProxy-race")
            );
            racePool.allowCoreThreadTimeOut(true);
            racerExecutor = racePool;

            ScheduledExecutorService sched = Executors.newSingleThreadScheduledExecutor(
                daemonThreadFactory("XtzWsProxy-maint")
            );
            maintenanceScheduler = sched;

            final ServerSocket listenSocket = ss;
            Thread acceptThread = new Thread(() -> acceptLoop(listenSocket, secretBytes, ioPool), "XtzWsProxy-accept");
            acceptThread.setDaemon(true);
            acceptThread.start();

            sched.scheduleWithFixedDelay(
                XtzWsProxy::sweepAndMaintainPool,
                POOL_SWEEP_INTERVAL_MS,
                POOL_SWEEP_INTERVAL_MS,
                TimeUnit.MILLISECONDS
            );
            sched.execute(XtzWsProxy::prewarmDefaultBuckets);

            startCfDomainRefreshOnce();
            return true;
        }
    }

    private static ThreadFactory daemonThreadFactory(final String prefix) {
        final AtomicInteger seq = new AtomicInteger(1);
        return r -> {
            Thread t = new Thread(r, prefix + "-" + seq.getAndIncrement());
            t.setDaemon(true);
            return t;
        };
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
        networkGeneration.incrementAndGet();

        ServerSocket ss = serverSocket;
        serverSocket = null;
        if (ss != null) {
            try {
                ss.close();
            } catch (IOException ignored) {
            }
        }

        // Detach all pooled, active, and in-flight sockets synchronously so state is immediately clean,
        // then close off the main UI thread (Conscrypt SSLSocket.close() sends TLS close_notify).
        List<RawWebSocket> stalePooled = detachPoolAll();
        List<ActiveSession> staleSessions = detachAllActiveSessions();
        List<Socket> staleSockets = detachAllTrackedSockets();
        closeDetachedOffMainThread(stalePooled, staleSessions, staleSockets);

        ScheduledExecutorService sched = maintenanceScheduler;
        maintenanceScheduler = null;
        if (sched != null) {
            sched.shutdownNow();
        }

        ExecutorService race = racerExecutor;
        racerExecutor = null;
        if (race != null) {
            race.shutdownNow();
        }

        ExecutorService io = sessionExecutor;
        sessionExecutor = null;
        if (io != null) {
            io.shutdownNow();
        }

        boundPort = 0;
    }

    private static boolean isCurrentProxyMatching(int port, String secretHex) {
        try {
            SharedPreferences prefs = MessagesController.getGlobalMainSettings();
            if (!prefs.getBoolean("proxy_enabled", false)) {
                return false;
            }
            SharedConfig.ProxyInfo cur = SharedConfig.currentProxy;
            if (cur == null || cur.settings == null) {
                return false;
            }
            return "127.0.0.1".equals(cur.settings.getAddress())
                && cur.settings.getPort() == port
                && ("dd" + secretHex).equalsIgnoreCase(cur.settings.getSecret());
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static void kickAllConnectionsManagers() {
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
    }

    private static void applyTelegramProxy(int port, String secretHex) {
        if (Looper.myLooper() != Looper.getMainLooper()) {
            AndroidUtilities.runOnUIThread(() -> applyTelegramProxy(port, secretHex));
            return;
        }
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
                if (info != null && info.settings != null
                    && "127.0.0.1".equals(info.settings.getAddress())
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
            kickAllConnectionsManagers();
            NotificationCenter.getGlobalInstance().postNotificationName(NotificationCenter.proxySettingsChanged);
        } catch (Throwable t) {
            lastError = shortErr(t);
            FileLog.e("XtzWsProxy: failed to apply Telegram proxy", t);
        }
    }

    private static void disableOurTelegramProxy(String secretHex) {
        if (Looper.myLooper() != Looper.getMainLooper()) {
            AndroidUtilities.runOnUIThread(() -> disableOurTelegramProxy(secretHex));
            return;
        }
        try {
            SharedConfig.loadProxyList();
            ArrayList<SharedConfig.ProxyInfo> toRemove = new ArrayList<>();
            for (SharedConfig.ProxyInfo info : SharedConfig.proxyList) {
                if (isInternalProxy(info) || (info != null && info.settings != null
                    && "127.0.0.1".equals(info.settings.getAddress())
                    && info.settings.getSecret() != null && secretHex != null && !secretHex.isEmpty()
                    && info.settings.getSecret().endsWith(secretHex))) {
                    toRemove.add(info);
                }
            }
            for (SharedConfig.ProxyInfo stale : toRemove) {
                SharedConfig.proxyList.remove(stale);
            }
            SharedConfig.ProxyInfo cur = SharedConfig.currentProxy;
            boolean activeIsOurs = isInternalProxy(cur) || (cur != null && cur.settings != null
                && "127.0.0.1".equals(cur.settings.getAddress())
                && cur.settings.getSecret() != null
                && (secretHex == null || secretHex.isEmpty() || cur.settings.getSecret().endsWith(secretHex)));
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

    private static void acceptLoop(ServerSocket ss, byte[] secretBytes, ExecutorService ioPool) {
        while (running && !ss.isClosed()) {
            try {
                Socket client = ss.accept();
                trackSocket(client);
                try {
                    client.setTcpNoDelay(true);
                    client.setReceiveBufferSize(SOCKET_BUFFER_SIZE);
                    client.setSendBufferSize(SOCKET_BUFFER_SIZE);
                } catch (Throwable ignored) {
                }
                try {
                    ioPool.execute(() -> handleClient(client, secretBytes, ioPool));
                } catch (RejectedExecutionException ree) {
                    closeTracked(client);
                }
            } catch (IOException e) {
                if (running) {
                    try {
                        Thread.sleep(150);
                    } catch (InterruptedException ie) {
                        break;
                    }
                }
            }
        }
    }

    private static void handleClient(Socket client, byte[] secretBytes, ExecutorService ioPool) {
        totalConnections.incrementAndGet();
        activeConnections.incrementAndGet();
        ActiveSession session = new ActiveSession(client);
        activeSessions.add(session);
        try {
            client.setSoTimeout(CLIENT_HANDSHAKE_TIMEOUT_MS);
            InputStream clientIn = new BufferedInputStream(client.getInputStream(), 16384);
            OutputStream clientOut = client.getOutputStream();

            byte[] handshake = readExact(clientIn, 64);
            client.setSoTimeout(BRIDGE_SO_TIMEOUT_MS);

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

            // Step 1: Try instant 0ms pickup from pre-warmed WS pool (with dead-on-write retry)
            RawWebSocket ws = null;
            if (!isTest) {
                registerActiveBucket(dc, hr.isMedia);
                for (int attempt = 0; attempt < POOL_MAX_PER_BUCKET; attempt++) {
                    PooledWs pooled = pollFromPool(dc, hr.isMedia);
                    if (pooled == null) {
                        break;
                    }
                    try {
                        pooled.ws.sendBinary(relayInit);
                        ws = pooled.ws;
                        poolHits.incrementAndGet();
                        lastRoute = pooled.routeLabel;
                        lastError = "";
                        if (pooled.isCf) {
                            cfConnections.incrementAndGet();
                        }
                        break;
                    } catch (IOException deadOnWrite) {
                        pooled.ws.closeQuietly();
                    }
                }
                scheduleRefillAsync(dc, hr.isMedia);
            }

            // Step 2: Pool miss or stale pooled socket -> run parallel Happy Eyeballs race
            if (ws == null) {
                RaceResult raced = connectWebSocketSmart(dc, hr.isMedia, isTest);
                if (raced != null && raced.ws != null) {
                    try {
                        raced.ws.sendBinary(relayInit);
                        ws = raced.ws;
                        lastRoute = raced.route.label;
                        lastError = "";
                        if (raced.route.isCf) {
                            cfConnections.incrementAndGet();
                        }
                    } catch (IOException sendErr) {
                        raced.ws.closeQuietly();
                        lastError = shortErr(sendErr);
                    }
                }
            }

            if (ws != null) {
                wsConnections.incrementAndGet();
                session.attachUpstream(ws);
                try {
                    bridgeWebSocket(session, client, clientIn, clientOut, ws, ctx, hr.protoInt, ioPool);
                } finally {
                    ws.closeQuietly();
                }
                return;
            }

            // Step 3: Direct TCP:443 fallback only when all WS and CF routes are unavailable
            String fallbackIp = isTest ? DC_TEST_IPS.get(dc) : DC_FALLBACK_IPS.get(dc);
            if (fallbackIp != null) {
                fallbackConnections.incrementAndGet();
                lastRoute = "TCP";
                bridgeTcpFallback(session, client, clientIn, clientOut, fallbackIp, 443, relayInit, ctx, ioPool);
            }
        } catch (Throwable t) {
            if (running && !session.isClosed()) {
                lastError = shortErr(t);
            }
        } finally {
            activeSessions.remove(session);
            session.closeAll();
            activeConnections.decrementAndGet();
        }
    }

    // ==================== Per-DC Pool Management ====================

    private static int bucketKey(int dc, boolean isMedia) {
        int mapped = (dc == 203) ? 2 : dc;
        return isMedia ? -mapped : mapped;
    }

    private static PoolBucket registerActiveBucket(int dc, boolean isMedia) {
        int mapped = (dc == 203) ? 2 : dc;
        if (mapped < 1 || mapped > 5) {
            return null;
        }
        int key = bucketKey(mapped, isMedia);
        PoolBucket existing = wsPool.get(key);
        if (existing != null) {
            existing.lastUsedMs = SystemClock.elapsedRealtime();
            return existing;
        }
        // Cap total tracked buckets so memory & idle FDs stay bounded
        if (wsPool.size() >= POOL_MAX_ACTIVE_BUCKETS) {
            evictLeastRecentlyUsedBucket();
        }
        PoolBucket created = new PoolBucket(mapped, isMedia);
        PoolBucket prev = wsPool.putIfAbsent(key, created);
        return prev != null ? prev : created;
    }

    private static void evictLeastRecentlyUsedBucket() {
        Integer oldestKey = null;
        long oldestTs = Long.MAX_VALUE;
        for (Map.Entry<Integer, PoolBucket> e : wsPool.entrySet()) {
            long ts = e.getValue().lastUsedMs;
            if (ts < oldestTs) {
                oldestTs = ts;
                oldestKey = e.getKey();
            }
        }
        if (oldestKey != null) {
            PoolBucket removed = wsPool.remove(oldestKey);
            if (removed != null) {
                removed.drainAndClose();
            }
        }
    }

    private static PooledWs pollFromPool(int dc, boolean isMedia) {
        int mapped = (dc == 203) ? 2 : dc;
        PoolBucket bucket = wsPool.get(bucketKey(mapped, isMedia));
        if (bucket == null) {
            return null;
        }
        long now = SystemClock.elapsedRealtime();
        long curGen = networkGeneration.get();
        return bucket.pollValid(now, curGen, POOL_MAX_AGE_MS);
    }

    private static void prewarmDefaultBuckets() {
        if (!running || inBackground) {
            return;
        }
        registerActiveBucket(2, false);
        registerActiveBucket(4, false);
        for (PoolBucket bucket : wsPool.values()) {
            scheduleRefillAsync(bucket.dc, bucket.isMedia);
        }
    }

    private static void scheduleRefillAsync(int dc, boolean isMedia) {
        if (!running || inBackground) {
            return;
        }
        int mapped = (dc == 203) ? 2 : dc;
        if (mapped < 1 || mapped > 5) {
            return;
        }
        PoolBucket bucket = registerActiveBucket(mapped, isMedia);
        if (bucket == null) {
            return;
        }
        long now = SystemClock.elapsedRealtime();
        if (now < bucket.nextRetryAtMs) {
            return;
        }
        int needed = POOL_TARGET_PER_BUCKET - bucket.size();
        if (needed <= 0) {
            return;
        }
        // Run parent refill waiter on sessionExecutor (separate from racerExecutor) so parent
        // waiters blocking on raceWave's CountDownLatch can never starve child racers.
        ExecutorService refillPool = sessionExecutor;
        if (refillPool == null || refillPool.isShutdown()) {
            return;
        }
        // Cap to 1 concurrent refill per bucket to avoid self-contention and burst storms
        if (!bucket.inFlightRefills.compareAndSet(0, 1)) {
            return;
        }
        final long gen = networkGeneration.get();
        try {
            refillPool.execute(() -> {
                boolean needMore = false;
                try {
                    if (!running || inBackground || gen != networkGeneration.get()) {
                        return;
                    }
                    RaceResult res = connectWebSocketSmart(bucket.dc, bucket.isMedia, false);
                    if (res != null && res.ws != null) {
                        if (!running || gen != networkGeneration.get()) {
                            res.ws.closeQuietly();
                            return;
                        }
                        bucket.resetBackoff();
                        PooledWs entry = new PooledWs(
                            res.ws,
                            res.route.label,
                            res.route.isCf,
                            SystemClock.elapsedRealtime(),
                            gen
                        );
                        if (!bucket.offer(entry)) {
                            res.ws.closeQuietly();
                        } else if (bucket.size() < POOL_TARGET_PER_BUCKET && !inBackground && running) {
                            needMore = true;
                        }
                    } else {
                        bucket.recordRefillFailure();
                    }
                } catch (Throwable ignored) {
                    bucket.recordRefillFailure();
                } finally {
                    bucket.inFlightRefills.set(0);
                }
                if (needMore && running && !inBackground && gen == networkGeneration.get()) {
                    scheduleRefillAsync(bucket.dc, bucket.isMedia);
                }
            });
        } catch (RejectedExecutionException ree) {
            bucket.inFlightRefills.set(0);
        }
    }

    private static void sweepAndMaintainPool() {
        try {
            long now = SystemClock.elapsedRealtime();
            long curGen = networkGeneration.get();
            for (PoolBucket bucket : wsPool.values()) {
                bucket.purgeExpired(now, curGen, POOL_MAX_AGE_MS);
                if (running && !inBackground && bucket.size() < POOL_TARGET_PER_BUCKET) {
                    scheduleRefillAsync(bucket.dc, bucket.isMedia);
                }
            }
        } catch (Throwable ignored) {
        }
    }

    private static void purgeStalePoolEntries(long maxAgeMs) {
        long now = SystemClock.elapsedRealtime();
        long curGen = networkGeneration.get();
        for (PoolBucket bucket : wsPool.values()) {
            bucket.purgeExpired(now, curGen, maxAgeMs);
        }
    }

    private static List<RawWebSocket> detachPoolAll() {
        List<RawWebSocket> detached = new ArrayList<>();
        for (PoolBucket bucket : wsPool.values()) {
            bucket.drainInto(detached);
            bucket.resetBackoff();
        }
        return detached;
    }

    private static void drainPoolAll() {
        List<RawWebSocket> detached = detachPoolAll();
        closeDetachedOffMainThread(detached, Collections.emptyList(), Collections.emptyList());
    }

    private static final class PooledWs {
        final RawWebSocket ws;
        final String routeLabel;
        final boolean isCf;
        final long createdAtMs;
        final long networkGen;

        PooledWs(RawWebSocket ws, String routeLabel, boolean isCf, long createdAtMs, long networkGen) {
            this.ws = ws;
            this.routeLabel = routeLabel;
            this.isCf = isCf;
            this.createdAtMs = createdAtMs;
            this.networkGen = networkGen;
        }
    }

    private static final class PoolBucket {
        final int dc;
        final boolean isMedia;
        final ArrayDeque<PooledWs> queue = new ArrayDeque<>(POOL_MAX_PER_BUCKET);
        final AtomicInteger inFlightRefills = new AtomicInteger(0);
        volatile long lastUsedMs = SystemClock.elapsedRealtime();
        volatile long backoffMs = 0;
        volatile long nextRetryAtMs = 0;

        PoolBucket(int dc, boolean isMedia) {
            this.dc = dc;
            this.isMedia = isMedia;
        }

        synchronized int size() {
            return queue.size();
        }

        synchronized boolean offer(PooledWs entry) {
            if (queue.size() >= POOL_MAX_PER_BUCKET) {
                return false;
            }
            queue.addLast(entry);
            return true;
        }

        synchronized PooledWs pollValid(long now, long curGen, long maxAgeMs) {
            lastUsedMs = now;
            while (!queue.isEmpty()) {
                PooledWs e = queue.pollFirst();
                if (e == null) {
                    break;
                }
                if (e.networkGen != curGen || (now - e.createdAtMs) >= maxAgeMs || e.ws.isClosed()) {
                    e.ws.closeQuietly();
                    continue;
                }
                return e;
            }
            return null;
        }

        synchronized void purgeExpired(long now, long curGen, long maxAgeMs) {
            Iterator<PooledWs> it = queue.iterator();
            while (it.hasNext()) {
                PooledWs e = it.next();
                if (e.networkGen != curGen || (now - e.createdAtMs) >= maxAgeMs || e.ws.isClosed()) {
                    it.remove();
                    e.ws.closeQuietly();
                }
            }
        }

        synchronized void drainInto(List<RawWebSocket> out) {
            while (!queue.isEmpty()) {
                PooledWs e = queue.pollFirst();
                if (e != null && e.ws != null) {
                    out.add(e.ws);
                }
            }
        }

        synchronized void drainAndClose() {
            while (!queue.isEmpty()) {
                PooledWs e = queue.pollFirst();
                if (e != null) {
                    e.ws.closeQuietly();
                }
            }
        }

        synchronized void resetBackoff() {
            backoffMs = 0;
            nextRetryAtMs = 0;
        }

        synchronized void recordRefillFailure() {
            backoffMs = (backoffMs <= 0)
                ? POOL_REFILL_BASE_BACKOFF_MS
                : Math.min(backoffMs * 2L, POOL_REFILL_MAX_BACKOFF_MS);
            nextRetryAtMs = SystemClock.elapsedRealtime() + backoffMs;
        }
    }

    // ==================== Handshake & Crypto ====================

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

    // ==================== Per-DC Routing & Happy Eyeballs Racing ====================

    private static final class DcRouteState {
        volatile String preferredRouteKey;
        volatile String preferredCfDomain;
        volatile boolean preferCfTls = true;
        final ConcurrentHashMap<String, Long> cooldownUntilMs = new ConcurrentHashMap<>();

        boolean isCooledDown(String key, long now) {
            Long until = cooldownUntilMs.get(key);
            return until != null && until > now;
        }

        void markFailed(RouteSpec route, long now) {
            cooldownUntilMs.put(route.routeKey, now + ROUTE_COOLDOWN_MS);
            if (route.routeKey.equals(preferredRouteKey)) {
                preferredRouteKey = null;
            }
        }

        void markSucceeded(RouteSpec route) {
            cooldownUntilMs.remove(route.routeKey);
            preferredRouteKey = route.routeKey;
            if (route.isCf && route.cfBaseDomain != null) {
                preferredCfDomain = route.cfBaseDomain;
                preferCfTls = route.secure;
                cfDomainCooldownMs.remove(route.cfBaseDomain);
            }
        }
    }

    private static DcRouteState getDcRouteState(int mappedDc) {
        DcRouteState state = dcRouteStates.get(mappedDc);
        if (state == null) {
            DcRouteState fresh = new DcRouteState();
            DcRouteState prev = dcRouteStates.putIfAbsent(mappedDc, fresh);
            state = prev != null ? prev : fresh;
        }
        return state;
    }

    private static final class RouteSpec {
        final String routeKey;
        final String label;
        final String connectHost;
        final String httpHost;
        final String sni;
        final boolean secure;
        final boolean isCf;
        final int tier;
        final String cfBaseDomain;
        final int timeoutMs;

        RouteSpec(
            String routeKey,
            String label,
            String connectHost,
            String httpHost,
            String sni,
            boolean secure,
            boolean isCf,
            int tier,
            String cfBaseDomain,
            int timeoutMs
        ) {
            this.routeKey = routeKey;
            this.label = label;
            this.connectHost = connectHost;
            this.httpHost = httpHost;
            this.sni = sni;
            this.secure = secure;
            this.isCf = isCf;
            this.tier = tier;
            this.cfBaseDomain = cfBaseDomain;
            this.timeoutMs = timeoutMs;
        }
    }

    private static final class RaceResult {
        final RawWebSocket ws;
        final RouteSpec route;

        RaceResult(RawWebSocket ws, RouteSpec route) {
            this.ws = ws;
            this.route = route;
        }
    }

    private static final class CachedDns {
        final InetAddress address;
        final long expiresAtMs;

        CachedDns(InetAddress address, long expiresAtMs) {
            this.address = address;
            this.expiresAtMs = expiresAtMs;
        }
    }

    private static List<RouteSpec> buildCandidates(int dc, boolean isMedia, boolean isTest, DcRouteState state, long now) {
        int mappedDc = (dc == 203) ? 2 : dc;
        String primaryDomain = "kws" + mappedDc + ".web.telegram.org";
        String tier1Domain = isMedia ? ("kws" + mappedDc + "-1.web.telegram.org") : primaryDomain;
        String[] pinnedIps = isTest ? null : DC_WS_IPS.get(dc);

        List<RouteSpec> tier1 = new ArrayList<>(4);
        if (pinnedIps != null && pinnedIps.length > 0) {
            String ip0 = pinnedIps[0];
            tier1.add(new RouteSpec(
                "F:" + ip0 + ":" + tier1Domain, "WS-Front",
                ip0, tier1Domain, FRONTING_SNI, true, false, 1, null, WS_CONNECT_TIMEOUT_MS
            ));
            tier1.add(new RouteSpec(
                "D:" + ip0 + ":" + tier1Domain, "WS-Direct",
                ip0, tier1Domain, tier1Domain, true, false, 1, null, WS_CONNECT_TIMEOUT_MS
            ));
            for (int i = 1; i < pinnedIps.length; i++) {
                String ipN = pinnedIps[i];
                tier1.add(new RouteSpec(
                    "F:" + ipN + ":" + primaryDomain, "WS-Front2",
                    ipN, primaryDomain, FRONTING_SNI, true, false, 1, null, WS_CONNECT_TIMEOUT_MS
                ));
                tier1.add(new RouteSpec(
                    "D:" + ipN + ":" + primaryDomain, "WS-Direct2",
                    ipN, primaryDomain, primaryDomain, true, false, 1, null, WS_CONNECT_TIMEOUT_MS
                ));
            }
        }

        List<RouteSpec> tier2 = new ArrayList<>(6);
        if (!isTest && mappedDc >= 1 && mappedDc <= 5 && !cfDomains.isEmpty()) {
            List<String> selectedDomains = new ArrayList<>(4);
            String prefCf = state.preferredCfDomain;
            if (prefCf != null && !prefCf.isEmpty() && !isCfDomainCooledDown(prefCf, now)) {
                selectedDomains.add(prefCf);
            }
            List<String> shuffled = new ArrayList<>(cfDomains);
            Collections.shuffle(shuffled, ThreadLocalRandom.current());
            for (String d : shuffled) {
                if (d.equals(prefCf) || isCfDomainCooledDown(d, now)) {
                    continue;
                }
                selectedDomains.add(d);
                if (selectedDomains.size() >= 3) {
                    break;
                }
            }
            // If all CF domains were cooled down, allow 2 fresh probes as last resort
            if (selectedDomains.isEmpty()) {
                for (int i = 0; i < Math.min(2, shuffled.size()); i++) {
                    selectedDomains.add(shuffled.get(i));
                }
            }
            boolean tlsFirst = state.preferCfTls;
            for (int i = 0; i < selectedDomains.size(); i++) {
                String base = selectedDomains.get(i);
                // CRITICAL: CF media MUST ALWAYS use kws{dc}.<domain> (never kws{dc}-1.<domain>)
                String cfHost = "kws" + mappedDc + "." + base;
                if (tlsFirst) {
                    tier2.add(new RouteSpec(
                        "CF443:" + base, "CF-TLS",
                        cfHost, cfHost, cfHost, true, true, 2, base, CF_CONNECT_TIMEOUT_MS
                    ));
                    if (i < 2) {
                        tier2.add(new RouteSpec(
                            "CF80:" + base, "CF-80",
                            cfHost, cfHost, null, false, true, 2, base, CF_CONNECT_TIMEOUT_MS
                        ));
                    }
                } else {
                    tier2.add(new RouteSpec(
                        "CF80:" + base, "CF-80",
                        cfHost, cfHost, null, false, true, 2, base, CF_CONNECT_TIMEOUT_MS
                    ));
                    if (i < 2) {
                        tier2.add(new RouteSpec(
                            "CF443:" + base, "CF-TLS",
                            cfHost, cfHost, cfHost, true, true, 2, base, CF_CONNECT_TIMEOUT_MS
                        ));
                    }
                }
            }
        }

        List<RouteSpec> tier3 = new ArrayList<>(1);
        tier3.add(new RouteSpec(
            "DNS:" + primaryDomain, "WS-DNS",
            primaryDomain, primaryDomain, primaryDomain, true, false, 3, null, WS_CONNECT_TIMEOUT_MS
        ));

        List<RouteSpec> all = new ArrayList<>(tier1.size() + tier2.size() + tier3.size());
        String prefKey = state.preferredRouteKey;
        boolean prefIsCf = prefKey != null && (prefKey.startsWith("CF443:") || prefKey.startsWith("CF80:"));
        if (prefIsCf) {
            all.addAll(tier2);
            all.addAll(tier1);
            all.addAll(tier3);
        } else {
            all.addAll(tier1);
            all.addAll(tier2);
            all.addAll(tier3);
        }

        // Partition into: preferred (not cooled) -> fresh (not cooled) -> cooled-down last resort
        List<RouteSpec> ordered = new ArrayList<>(all.size());
        List<RouteSpec> cooled = new ArrayList<>();
        RouteSpec preferred = null;
        for (RouteSpec r : all) {
            boolean isCooled = state.isCooledDown(r.routeKey, now)
                || (r.isCf && r.cfBaseDomain != null && isCfDomainCooledDown(r.cfBaseDomain, now));
            if (prefKey != null && prefKey.equals(r.routeKey) && !isCooled) {
                preferred = r;
            } else if (!isCooled) {
                ordered.add(r);
            } else {
                cooled.add(r);
            }
        }
        if (preferred != null) {
            ordered.add(0, preferred);
        }
        ordered.addAll(cooled);
        return ordered;
    }

    private static boolean isCfDomainCooledDown(String baseDomain, long now) {
        Long until = cfDomainCooldownMs.get(baseDomain);
        return until != null && until > now;
    }

    private static RaceResult connectWebSocketSmart(int dc, boolean isMedia, boolean isTest) {
        if (!running) {
            return null;
        }
        String path = isTest ? "/apiws_test" : "/apiws";
        int mappedDc = (dc == 203) ? 2 : dc;
        DcRouteState state = getDcRouteState(mappedDc);
        long now = SystemClock.elapsedRealtime();

        List<RouteSpec> candidates = buildCandidates(dc, isMedia, isTest, state, now);
        if (candidates.isEmpty()) {
            return null;
        }

        // Wave 1: pick up to 3 diverse candidates (winner + peer + cross-tier hedge)
        List<RouteSpec> wave1 = new ArrayList<>(3);
        RouteSpec first = candidates.get(0);
        wave1.add(first);

        RouteSpec sameTierAlt = null;
        RouteSpec crossTierHedge = null;
        for (int i = 1; i < candidates.size(); i++) {
            RouteSpec c = candidates.get(i);
            if (sameTierAlt == null && c.tier == first.tier) {
                sameTierAlt = c;
            } else if (crossTierHedge == null && c.tier != first.tier) {
                crossTierHedge = c;
            }
            if (sameTierAlt != null && crossTierHedge != null) {
                break;
            }
        }
        if (sameTierAlt != null) {
            wave1.add(sameTierAlt);
        }
        if (crossTierHedge != null) {
            wave1.add(crossTierHedge);
        }
        for (int i = 1; i < candidates.size() && wave1.size() < 3; i++) {
            RouteSpec c = candidates.get(i);
            if (!wave1.contains(c)) {
                wave1.add(c);
            }
        }

        RaceResult win1 = raceWave(wave1, path, state, true, RACE_WAVE1_BUDGET_MS);
        if (win1 != null) {
            return win1;
        }
        if (!running) {
            return null;
        }

        // Wave 2: pick up to 3 remaining untried candidates (no stagger)
        List<RouteSpec> wave2 = new ArrayList<>(3);
        for (RouteSpec c : candidates) {
            if (!wave1.contains(c)) {
                wave2.add(c);
                if (wave2.size() >= 3) {
                    break;
                }
            }
        }
        if (wave2.isEmpty()) {
            return null;
        }
        return raceWave(wave2, path, state, false, RACE_WAVE2_BUDGET_MS);
    }

    private static RaceResult raceWave(
        List<RouteSpec> routes,
        String path,
        DcRouteState state,
        boolean staggerPrimary,
        int overallBudgetMs
    ) {
        int count = routes.size();
        if (count == 0) {
            return null;
        }
        if (count == 1) {
            RouteSpec r = routes.get(0);
            AtomicReference<Socket> sockRef = new AtomicReference<>();
            RawWebSocket ws = tryConnectWs(r, path, sockRef, null);
            if (ws != null) {
                state.markSucceeded(r);
                return new RaceResult(ws, r);
            }
            state.markFailed(r, SystemClock.elapsedRealtime());
            return null;
        }

        ExecutorService pool = racerExecutor;
        if (pool == null || pool.isShutdown()) {
            // Sequential fallback if racer pool unavailable
            for (RouteSpec r : routes) {
                if (!running) return null;
                RawWebSocket ws = tryConnectWs(r, path, new AtomicReference<>(), null);
                if (ws != null) {
                    state.markSucceeded(r);
                    return new RaceResult(ws, r);
                }
                state.markFailed(r, SystemClock.elapsedRealtime());
            }
            return null;
        }

        final long deadlineMs = SystemClock.elapsedRealtime() + overallBudgetMs;
        final AtomicReference<RaceResult> winner = new AtomicReference<>(null);
        final AtomicBoolean cancelled = new AtomicBoolean(false);
        final CountDownLatch doneLatch = new CountDownLatch(1);
        final CountDownLatch primaryFailedLatch = new CountDownLatch(1);
        final AtomicInteger remaining = new AtomicInteger(count);
        final List<AtomicReference<Socket>> inFlightSockets = Collections.synchronizedList(new ArrayList<>(count));

        final Runnable cancelLosers = () -> {
            cancelled.set(true);
            synchronized (inFlightSockets) {
                for (AtomicReference<Socket> ref : inFlightSockets) {
                    Socket s = ref.getAndSet(null);
                    if (s != null) {
                        closeTracked(s);
                    }
                }
            }
        };

        // Helper to launch a single candidate
        for (int idx = 0; idx < count; idx++) {
            final int i = idx;
            final RouteSpec route = routes.get(i);
            final AtomicReference<Socket> mySocketRef = new AtomicReference<>();
            inFlightSockets.add(mySocketRef);

            if (i == 1 && staggerPrimary) {
                // Give primary route a brief head start (180ms); wake immediately if primary wins or fast-fails
                long staggerEnd = Math.min(deadlineMs, SystemClock.elapsedRealtime() + RACE_STAGGER_MS);
                while (winner.get() == null && primaryFailedLatch.getCount() > 0 && running) {
                    long rem = staggerEnd - SystemClock.elapsedRealtime();
                    if (rem <= 0) break;
                    try {
                        if (doneLatch.await(Math.min(rem, 40L), TimeUnit.MILLISECONDS)) {
                            break;
                        }
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        cancelLosers.run();
                        return null;
                    }
                }
                if (winner.get() != null || !running) {
                    remaining.addAndGet(-(count - i));
                    break;
                }
            }

            try {
                pool.execute(() -> {
                    try {
                        if (cancelled.get() || !running) {
                            return;
                        }
                        RawWebSocket ws = tryConnectWs(route, path, mySocketRef, cancelled);
                        if (ws != null) {
                            // Detach winning socket from cancel list BEFORE cancelling losers
                            mySocketRef.set(null);
                            RaceResult result = new RaceResult(ws, route);
                            if (!cancelled.get() && winner.compareAndSet(null, result)) {
                                state.markSucceeded(route);
                                doneLatch.countDown();
                                cancelLosers.run();
                            } else {
                                ws.closeQuietly();
                            }
                        } else {
                            if (!cancelled.get()) {
                                state.markFailed(route, SystemClock.elapsedRealtime());
                            }
                            if (i == 0) {
                                primaryFailedLatch.countDown();
                            }
                        }
                    } finally {
                        if (remaining.decrementAndGet() <= 0) {
                            doneLatch.countDown();
                        }
                    }
                });
            } catch (RejectedExecutionException ree) {
                if (i == 0) {
                    primaryFailedLatch.countDown();
                }
                if (remaining.decrementAndGet() <= 0) {
                    doneLatch.countDown();
                }
            }
        }

        long waitMs = Math.max(50L, deadlineMs - SystemClock.elapsedRealtime());
        try {
            doneLatch.await(waitMs, TimeUnit.MILLISECONDS);
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
        }

        // Atomically close the race so a late racer can never win and leak a socket after return
        winner.compareAndSet(null, RACE_CANCELLED);
        RaceResult win = winner.get();
        cancelLosers.run();
        return (win != null && win != RACE_CANCELLED) ? win : null;
    }

    // ==================== TLS / WebSocket Handshake ====================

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
                // CA-chain-only TrustManager (no SNI-vs-CN hostname mismatch check for SNI fronting;
                // Telegram edge IPs serve varying IP-default certs *.telegram.org / *.telesco.pe / *.t.me)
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

    private static InetAddress resolveWithCache(String host) throws IOException {
        long now = SystemClock.elapsedRealtime();
        CachedDns cached = dnsCache.get(host);
        if (cached != null && now < cached.expiresAtMs) {
            return cached.address;
        }
        InetAddress addr = InetAddress.getByName(host);
        dnsCache.put(host, new CachedDns(addr, now + DNS_CACHE_TTL_MS));
        return addr;
    }

    private static RawWebSocket tryConnectWs(
        RouteSpec route,
        String path,
        AtomicReference<Socket> cancelHandle,
        AtomicBoolean cancelled
    ) {
        long deadlineMs = SystemClock.elapsedRealtime() + route.timeoutMs;
        Socket raw = null;
        Socket transport = null;
        try {
            InetAddress addr = (route.tier == 1)
                ? InetAddress.getByName(route.connectHost)
                : resolveWithCache(route.connectHost);

            int remConnect = (int) (deadlineMs - SystemClock.elapsedRealtime());
            if (remConnect <= 100 || !running || (cancelled != null && cancelled.get())) {
                return null;
            }

            raw = new Socket();
            trackSocket(raw);
            if (cancelHandle != null) {
                cancelHandle.set(raw);
            }
            if (cancelled != null && cancelled.get()) {
                closeTracked(raw);
                return null;
            }
            raw.setTcpNoDelay(true);
            raw.setKeepAlive(true);
            try {
                raw.setReceiveBufferSize(SOCKET_BUFFER_SIZE);
                raw.setSendBufferSize(SOCKET_BUFFER_SIZE);
            } catch (Throwable ignored) {
            }
            raw.connect(new InetSocketAddress(addr, route.secure ? 443 : 80), remConnect);

            if (route.secure) {
                int remTls = (int) (deadlineMs - SystemClock.elapsedRealtime());
                if (remTls <= 100 || !running || (cancelled != null && cancelled.get())) {
                    closeTracked(raw);
                    return null;
                }
                boolean fronted = route.sni != null && !route.sni.equalsIgnoreCase(route.httpHost);
                SSLSocketFactory factory = fronted
                    ? getFrontingSocketFactory()
                    : (SSLSocketFactory) SSLSocketFactory.getDefault();
                String sniHost = (route.sni != null && !route.sni.isEmpty()) ? route.sni : route.httpHost;
                SSLSocket ssl = (SSLSocket) factory.createSocket(raw, sniHost, 443, true);
                transport = ssl;
                // ssl now owns raw (autoClose=true): swap tracking entry so raw never lingers in trackedSockets
                trackedSockets.remove(raw);
                trackSocket(ssl);
                if (cancelHandle != null) {
                    cancelHandle.set(ssl);
                }
                if (cancelled != null && cancelled.get()) {
                    closeTracked(ssl);
                    return null;
                }
                ssl.setSoTimeout(remTls);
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
            }

            int remHttp = (int) (deadlineMs - SystemClock.elapsedRealtime());
            if (remHttp <= 100 || !running || (cancelled != null && cancelled.get())) {
                closeTracked(transport);
                return null;
            }
            transport.setSoTimeout(remHttp);

            byte[] keyRaw = new byte[16];
            RANDOM.nextBytes(keyRaw);
            String wsKey = Base64.encodeToString(keyRaw, Base64.NO_WRAP);

            String req = "GET " + path + " HTTP/1.1\r\n"
                + "Host: " + route.httpHost + "\r\n"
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
                if (route.isCf && route.cfBaseDomain != null) {
                    cfDomainCooldownMs.put(route.cfBaseDomain, SystemClock.elapsedRealtime() + ROUTE_COOLDOWN_MS);
                }
                closeTracked(transport);
                return null;
            }
            // Drain remaining HTTP headers until blank line (reject premature EOF mid-header)
            while (true) {
                String line = readHttpLine(in);
                if (line == null) {
                    lastError = "ws header eof";
                    if (route.isCf && route.cfBaseDomain != null) {
                        cfDomainCooldownMs.put(route.cfBaseDomain, SystemClock.elapsedRealtime() + ROUTE_COOLDOWN_MS);
                    }
                    closeTracked(transport);
                    return null;
                }
                if (line.isEmpty()) {
                    break;
                }
            }
            transport.setSoTimeout(BRIDGE_SO_TIMEOUT_MS);
            return new RawWebSocket(transport, in, out);
        } catch (Throwable t) {
            if (running && (cancelled == null || !cancelled.get())) {
                lastError = shortErr(t);
            }
            if (transport != null) {
                closeTracked(transport);
            }
            if (raw != null && raw != transport) {
                closeTracked(raw);
            }
            return null;
        }
    }

    // ==================== CF Domain List Refresh ====================

    private static void startCfDomainRefreshOnce() {
        if (!cfRefreshStarted.compareAndSet(false, true)) {
            return;
        }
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

    // ==================== Bidirectional Bridges ====================

    private static void bridgeWebSocket(
        ActiveSession session,
        Socket client,
        InputStream clientIn,
        OutputStream clientOut,
        RawWebSocket ws,
        CryptoCtx ctx,
        int protoInt,
        ExecutorService ioPool
    ) {
        final MsgSplitter splitter = new MsgSplitter(protoInt);
        final AtomicLong pendingWriteSinceMs = new AtomicLong(0);
        final AtomicLong lastActivityMs = new AtomicLong(SystemClock.elapsedRealtime());

        Runnable downTask = () -> {
            try {
                while (running && !session.isClosed()) {
                    byte[] payload = ws.readBinary();
                    if (payload == null) {
                        break;
                    }
                    if (payload == READ_TIMEOUT_SENTINEL) {
                        long now = SystemClock.elapsedRealtime();
                        long pending = pendingWriteSinceMs.get();
                        if (pending != 0 && (now - pending) > STALLED_WRITE_TIMEOUT_MS) {
                            break;
                        }
                        if ((now - lastActivityMs.get()) > ABSOLUTE_IDLE_TIMEOUT_MS) {
                            break;
                        }
                        continue;
                    }
                    if (payload.length == 0) {
                        continue;
                    }
                    pendingWriteSinceMs.set(0);
                    lastActivityMs.set(SystemClock.elapsedRealtime());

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
                session.closeAll();
            }
        };

        try {
            ioPool.execute(downTask);
        } catch (RejectedExecutionException ree) {
            session.closeAll();
            return;
        }

        byte[] buf = new byte[32768];
        try {
            while (running && !session.isClosed()) {
                int n;
                try {
                    n = clientIn.read(buf);
                } catch (SocketTimeoutException ste) {
                    continue;
                }
                if (n <= 0) {
                    byte[] tail = splitter.flush();
                    if (tail != null && tail.length > 0) {
                        ws.sendBinary(tail);
                    }
                    break;
                }
                byte[] plain = ctx.cltDec.update(buf, 0, n);
                if (plain == null || plain.length == 0) {
                    continue;
                }
                byte[] tgCipher = ctx.tgEnc.update(plain);
                if (tgCipher == null || tgCipher.length == 0) {
                    continue;
                }
                List<byte[]> packets = splitter.split(tgCipher, plain);
                if (ws.sendBinaryBatch(packets)) {
                    long now = SystemClock.elapsedRealtime();
                    pendingWriteSinceMs.compareAndSet(0, now);
                    lastActivityMs.set(now);
                }
            }
        } catch (Throwable ignored) {
        } finally {
            session.closeAll();
        }
    }

    private static void bridgeTcpFallback(
        ActiveSession session,
        Socket client,
        InputStream clientIn,
        OutputStream clientOut,
        String host,
        int port,
        byte[] relayInit,
        CryptoCtx ctx,
        ExecutorService ioPool
    ) {
        Socket upstream = new Socket();
        trackSocket(upstream);
        session.attachUpstreamSocket(upstream);
        final AtomicLong pendingWriteSinceMs = new AtomicLong(0);
        final AtomicLong lastActivityMs = new AtomicLong(SystemClock.elapsedRealtime());
        try {
            upstream.setTcpNoDelay(true);
            upstream.setKeepAlive(true);
            try {
                upstream.setReceiveBufferSize(SOCKET_BUFFER_SIZE);
                upstream.setSendBufferSize(SOCKET_BUFFER_SIZE);
            } catch (Throwable ignored) {
            }
            upstream.connect(new InetSocketAddress(host, port), TCP_FALLBACK_TIMEOUT_MS);
            upstream.setSoTimeout(BRIDGE_SO_TIMEOUT_MS);

            InputStream upIn = new BufferedInputStream(upstream.getInputStream(), 16384);
            OutputStream upOut = upstream.getOutputStream();
            upOut.write(relayInit);
            upOut.flush();

            Runnable downTask = () -> {
                byte[] b = new byte[32768];
                try {
                    while (running && !session.isClosed()) {
                        int n;
                        try {
                            n = upIn.read(b);
                        } catch (SocketTimeoutException ste) {
                            long now = SystemClock.elapsedRealtime();
                            long pending = pendingWriteSinceMs.get();
                            if (pending != 0 && (now - pending) > STALLED_WRITE_TIMEOUT_MS) {
                                break;
                            }
                            if ((now - lastActivityMs.get()) > ABSOLUTE_IDLE_TIMEOUT_MS) {
                                break;
                            }
                            continue;
                        }
                        if (n <= 0) break;
                        pendingWriteSinceMs.set(0);
                        lastActivityMs.set(SystemClock.elapsedRealtime());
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
                    session.closeAll();
                }
            };

            try {
                ioPool.execute(downTask);
            } catch (RejectedExecutionException ree) {
                session.closeAll();
                return;
            }

            byte[] b = new byte[32768];
            while (running && !session.isClosed()) {
                int n;
                try {
                    n = clientIn.read(b);
                } catch (SocketTimeoutException ste) {
                    continue;
                }
                if (n <= 0) break;
                byte[] plain = ctx.cltDec.update(b, 0, n);
                if (plain == null || plain.length == 0) continue;
                byte[] enc = ctx.tgEnc.update(plain);
                if (enc != null && enc.length > 0) {
                    upOut.write(enc);
                    upOut.flush();
                    long now = SystemClock.elapsedRealtime();
                    pendingWriteSinceMs.compareAndSet(0, now);
                    lastActivityMs.set(now);
                }
            }
        } catch (Throwable t) {
            if (running && !session.isClosed()) {
                lastError = shortErr(t);
            }
        } finally {
            session.closeAll();
            closeTracked(upstream);
        }
    }

    // ==================== O(N) MTProto MsgSplitter ====================

    private static final class MsgSplitter {
        private static final int INITIAL_CAP = 8192;
        private static final int SHRINK_THRESHOLD = 256 * 1024;
        private static final int MAX_PACKET_LEN = 16 * 1024 * 1024;

        private final int proto;
        private byte[] cipherArr = new byte[INITIAL_CAP];
        private byte[] plainArr = new byte[INITIAL_CAP];
        private int head = 0;
        private int tail = 0;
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
            if (plain == null || plain.length != cipher.length) {
                disabled = true;
                return Collections.singletonList(cipher);
            }

            append(cipher, plain);

            List<byte[]> out = new ArrayList<>(2);
            while (head < tail) {
                int avail = tail - head;
                int pktLen = nextPacketLen(plainArr, head, avail);
                if (pktLen < 0) {
                    break;
                }
                if (pktLen == 0) {
                    byte[] rest = Arrays.copyOfRange(cipherArr, head, tail);
                    out.add(rest);
                    head = 0;
                    tail = 0;
                    disabled = true;
                    break;
                }
                byte[] pkt = Arrays.copyOfRange(cipherArr, head, head + pktLen);
                out.add(pkt);
                head += pktLen;
            }

            if (head == tail) {
                head = 0;
                tail = 0;
                if (cipherArr.length > SHRINK_THRESHOLD) {
                    cipherArr = new byte[INITIAL_CAP];
                    plainArr = new byte[INITIAL_CAP];
                }
            }
            return out;
        }

        byte[] flush() {
            if (head >= tail) {
                return null;
            }
            byte[] rem = Arrays.copyOfRange(cipherArr, head, tail);
            head = 0;
            tail = 0;
            return rem;
        }

        private void append(byte[] c, byte[] p) {
            int addLen = c.length;
            if (tail + addLen > cipherArr.length) {
                if (head > 0) {
                    int rem = tail - head;
                    System.arraycopy(cipherArr, head, cipherArr, 0, rem);
                    System.arraycopy(plainArr, head, plainArr, 0, rem);
                    tail = rem;
                    head = 0;
                }
                if (tail + addLen > cipherArr.length) {
                    int newCap = Math.max(cipherArr.length * 2, tail + addLen);
                    cipherArr = Arrays.copyOf(cipherArr, newCap);
                    plainArr = Arrays.copyOf(plainArr, newCap);
                }
            }
            System.arraycopy(c, 0, cipherArr, tail, addLen);
            System.arraycopy(p, 0, plainArr, tail, addLen);
            tail += addLen;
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
                if (payloadLen <= 0 || payloadLen > MAX_PACKET_LEN) return 0;
                int total = headerLen + payloadLen;
                return avail >= total ? total : -1;
            } else if (proto == PROTO_INTERMEDIATE || proto == PROTO_PADDED_INTERMEDIATE) {
                if (avail < 4) return -1;
                int payloadLen = ((p[offset] & 0xFF)
                    | ((p[offset + 1] & 0xFF) << 8)
                    | ((p[offset + 2] & 0xFF) << 16)
                    | ((p[offset + 3] & 0xFF) << 24)) & 0x7FFFFFFF;
                if (payloadLen <= 0 || payloadLen > MAX_PACKET_LEN) return 0;
                int total = 4 + payloadLen;
                return avail >= total ? total : -1;
            }
            return 0;
        }
    }

    // ==================== RFC 6455 RawWebSocket (Single-Write, Zero Client Ping) ====================

    private static final class RawWebSocket {
        private final Socket socket;
        private final DataInputStream in;
        private final OutputStream out;
        private final Object writeLock = new Object();
        private final ByteArrayOutputStream frag = new ByteArrayOutputStream();
        private final AtomicBoolean closed = new AtomicBoolean(false);

        RawWebSocket(Socket socket, InputStream in, OutputStream out) {
            this.socket = socket;
            this.in = new DataInputStream(in);
            this.out = out;
        }

        boolean isClosed() {
            return closed.get()
                || socket.isClosed()
                || !socket.isConnected()
                || socket.isInputShutdown()
                || socket.isOutputShutdown();
        }

        void sendBinary(byte[] data) throws IOException {
            // NEVER send 0-byte OP_BINARY (0x2): Telegram kws server kills connection immediately!
            if (data == null || data.length == 0) {
                return;
            }
            sendFrame(0x2, data);
        }

        boolean sendBinaryBatch(List<byte[]> packets) throws IOException {
            if (packets == null || packets.isEmpty()) {
                return false;
            }
            int nonEmptyCount = 0;
            int totalBytes = 0;
            byte[] single = null;
            for (int i = 0; i < packets.size(); i++) {
                byte[] pkt = packets.get(i);
                if (pkt != null && pkt.length > 0) {
                    nonEmptyCount++;
                    single = pkt;
                    totalBytes += frameByteSize(pkt.length);
                }
            }
            if (nonEmptyCount == 0) {
                return false;
            }
            if (nonEmptyCount == 1) {
                sendFrame(0x2, single);
                return true;
            }
            byte[] batch = new byte[totalBytes];
            int pos = 0;
            for (int i = 0; i < packets.size(); i++) {
                byte[] pkt = packets.get(i);
                if (pkt != null && pkt.length > 0) {
                    pos = writeMaskedFrameInto(batch, pos, 0x2, pkt);
                }
            }
            synchronized (writeLock) {
                out.write(batch, 0, pos);
                out.flush();
            }
            return true;
        }

        private static int frameByteSize(int payloadLen) {
            int hdr = 2 + 4; // fin/op + mask/len + 4-byte mask
            if (payloadLen >= 126 && payloadLen < 65536) {
                hdr += 2;
            } else if (payloadLen >= 65536) {
                hdr += 8;
            }
            return hdr + payloadLen;
        }

        private static int writeMaskedFrameInto(byte[] dst, int pos, int opcode, byte[] data) {
            int len = data != null ? data.length : 0;
            int maskInt = ThreadLocalRandom.current().nextInt();
            byte m0 = (byte) ((maskInt >>> 24) & 0xFF);
            byte m1 = (byte) ((maskInt >>> 16) & 0xFF);
            byte m2 = (byte) ((maskInt >>> 8) & 0xFF);
            byte m3 = (byte) (maskInt & 0xFF);

            dst[pos++] = (byte) (0x80 | (opcode & 0x0F));
            if (len < 126) {
                dst[pos++] = (byte) (0x80 | len);
            } else if (len < 65536) {
                dst[pos++] = (byte) (0x80 | 126);
                dst[pos++] = (byte) ((len >>> 8) & 0xFF);
                dst[pos++] = (byte) (len & 0xFF);
            } else {
                dst[pos++] = (byte) (0x80 | 127);
                long l = len;
                for (int i = 7; i >= 0; i--) {
                    dst[pos++] = (byte) ((l >>> (i * 8)) & 0xFF);
                }
            }
            dst[pos++] = m0;
            dst[pos++] = m1;
            dst[pos++] = m2;
            dst[pos++] = m3;

            if (len > 0) {
                int i = 0;
                int limit4 = len - 3;
                while (i < limit4) {
                    dst[pos++] = (byte) (data[i] ^ m0);
                    dst[pos++] = (byte) (data[i + 1] ^ m1);
                    dst[pos++] = (byte) (data[i + 2] ^ m2);
                    dst[pos++] = (byte) (data[i + 3] ^ m3);
                    i += 4;
                }
                while (i < len) {
                    byte mk = (i & 3) == 0 ? m0 : ((i & 3) == 1 ? m1 : ((i & 3) == 2 ? m2 : m3));
                    dst[pos++] = (byte) (data[i] ^ mk);
                    i++;
                }
            }
            return pos;
        }

        private void sendFrame(int opcode, byte[] data) throws IOException {
            int len = data != null ? data.length : 0;
            byte[] frame = new byte[frameByteSize(len)];
            int pos = writeMaskedFrameInto(frame, 0, opcode, data);
            synchronized (writeLock) {
                out.write(frame, 0, pos);
                out.flush();
            }
        }

        byte[] readBinary() throws IOException {
            while (true) {
                int b0;
                try {
                    // Only treat SocketTimeoutException as an idle tick at an exact frame boundary!
                    b0 = in.read();
                } catch (SocketTimeoutException ste) {
                    return READ_TIMEOUT_SENTINEL;
                }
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
                    // Echo OP_CLOSE (status code if present) cleanly before closing
                    try {
                        byte[] closeAck = payload.length >= 2 ? Arrays.copyOf(payload, 2) : new byte[0];
                        sendFrame(0x8, closeAck);
                    } catch (Throwable ignored) {
                    }
                    return null;
                } else if (opcode == 0x9) {
                    // Reply OP_PONG to server-initiated OP_PING only
                    byte[] pongPayload = payload.length <= 125 ? payload : Arrays.copyOf(payload, 125);
                    sendFrame(0xA, pongPayload);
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
            if (closed.compareAndSet(false, true)) {
                XtzWsProxy.closeTracked(socket);
            }
        }
    }

    // ==================== Session & Socket Tracking ====================

    private static final class ActiveSession {
        private final Socket client;
        private volatile RawWebSocket upstreamWs;
        private volatile Socket upstreamTcp;
        private final AtomicBoolean closed = new AtomicBoolean(false);

        ActiveSession(Socket client) {
            this.client = client;
        }

        void attachUpstream(RawWebSocket ws) {
            this.upstreamWs = ws;
            if (closed.get() && ws != null) {
                ws.closeQuietly();
            }
        }

        void attachUpstreamSocket(Socket s) {
            this.upstreamTcp = s;
            if (closed.get() && s != null) {
                closeTracked(s);
            }
        }

        boolean isClosed() {
            return closed.get();
        }

        void closeAll() {
            if (closed.compareAndSet(false, true)) {
                RawWebSocket ws = upstreamWs;
                if (ws != null) {
                    ws.closeQuietly();
                }
                Socket tcp = upstreamTcp;
                if (tcp != null) {
                    closeTracked(tcp);
                }
                closeTracked(client);
            }
        }
    }

    private static void trackSocket(Socket s) {
        if (s != null) {
            trackedSockets.add(s);
        }
    }

    private static void closeTracked(Socket s) {
        if (s != null) {
            trackedSockets.remove(s);
            closeQuietly(s);
        }
    }

    private static List<ActiveSession> detachAllActiveSessions() {
        List<ActiveSession> snapshot = new ArrayList<>(activeSessions);
        activeSessions.removeAll(snapshot);
        return snapshot;
    }

    private static List<Socket> detachAllTrackedSockets() {
        List<Socket> snapshot = new ArrayList<>(trackedSockets);
        trackedSockets.removeAll(snapshot);
        return snapshot;
    }

    private static void closeDetachedOffMainThread(
        List<RawWebSocket> wsList,
        List<ActiveSession> sessions,
        List<Socket> sockets
    ) {
        if (wsList.isEmpty() && sessions.isEmpty() && sockets.isEmpty()) {
            return;
        }
        Runnable closer = () -> {
            for (RawWebSocket ws : wsList) {
                if (ws != null) {
                    ws.closeQuietly();
                }
            }
            for (ActiveSession s : sessions) {
                if (s != null) {
                    s.closeAll();
                }
            }
            for (Socket s : sockets) {
                closeQuietly(s);
            }
        };
        Thread t = new Thread(closer, "XtzWsProxy-close");
        t.setDaemon(true);
        t.start();
    }

    // ==================== Low-level Utilities ====================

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
