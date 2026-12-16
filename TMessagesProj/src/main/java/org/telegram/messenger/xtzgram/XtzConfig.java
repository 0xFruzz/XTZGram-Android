package org.telegram.messenger.xtzgram;

import android.content.Context;
import android.content.SharedPreferences;

import org.telegram.messenger.ApplicationLoader;

public final class XtzConfig {

    private static final String PREFS_NAME = "xtzgram_config";

    public static final String KEY_GHOST_ENABLED = "ghost_mode_enabled";
    public static final String KEY_GHOST_HIDE_ONLINE = "ghost_hide_online";
    public static final String KEY_GHOST_HIDE_ACTIVITY = "ghost_hide_activity";
    public static final String KEY_GHOST_HIDE_READ = "ghost_hide_read";
    public static final String KEY_GHOST_HIDE_STORIES = "ghost_hide_stories";

    public static final String KEY_ALLOW_PROTECTED_COPY = "allow_protected_copy";
    public static final String KEY_KEEP_VIEW_ONCE_MEDIA = "keep_view_once_media";

    public static final String KEY_SAVE_DELETED = "save_deleted_messages";
    public static final String KEY_SAVE_EDITS = "save_edit_history";

    public static final String KEY_HIDE_PHONE = "hide_phone_number";
    public static final String KEY_SHOW_USER_IDS = "show_user_ids";

    public static final String KEY_WS_PROXY_ENABLED = "ws_proxy_enabled";
    public static final String KEY_WS_PROXY_PORT = "ws_proxy_port";
    public static final String KEY_WS_PROXY_SECRET = "ws_proxy_secret";

    private static volatile SharedPreferences prefs;

    private XtzConfig() {
    }

    private static SharedPreferences getPrefs() {
        SharedPreferences p = prefs;
        if (p == null) {
            synchronized (XtzConfig.class) {
                p = prefs;
                if (p == null && ApplicationLoader.applicationContext != null) {
                    p = ApplicationLoader.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
                    prefs = p;
                }
            }
        }
        return p;
    }

    private static boolean getBool(String key, boolean def) {
        SharedPreferences p = getPrefs();
        return p != null ? p.getBoolean(key, def) : def;
    }

    private static void setBool(String key, boolean value) {
        SharedPreferences p = getPrefs();
        if (p != null) {
            p.edit().putBoolean(key, value).apply();
        }
    }

    // --- Ghost mode settings (matches XTZGram Desktop privacy_policy.h) ---

    public static boolean isGhostModeEnabled() {
        return getBool(KEY_GHOST_ENABLED, false);
    }

    public static void setGhostModeEnabled(boolean v) {
        setBool(KEY_GHOST_ENABLED, v);
    }

    public static boolean isGhostHideOnline() {
        return getBool(KEY_GHOST_HIDE_ONLINE, true);
    }

    public static void setGhostHideOnline(boolean v) {
        setBool(KEY_GHOST_HIDE_ONLINE, v);
    }

    public static boolean isGhostHideActivity() {
        return getBool(KEY_GHOST_HIDE_ACTIVITY, true);
    }

    public static void setGhostHideActivity(boolean v) {
        setBool(KEY_GHOST_HIDE_ACTIVITY, v);
    }

    public static boolean isGhostHideReadReceipts() {
        return getBool(KEY_GHOST_HIDE_READ, true);
    }

    public static void setGhostHideReadReceipts(boolean v) {
        setBool(KEY_GHOST_HIDE_READ, v);
    }

    public static boolean isGhostHideStoryViews() {
        return getBool(KEY_GHOST_HIDE_STORIES, true);
    }

    public static void setGhostHideStoryViews(boolean v) {
        setBool(KEY_GHOST_HIDE_STORIES, v);
    }

    // --- Effective signal suppression helpers ---

    public static boolean suppressOnline() {
        return isGhostModeEnabled() && isGhostHideOnline();
    }

    public static boolean suppressActivity() {
        return isGhostModeEnabled() && isGhostHideActivity();
    }

    public static boolean suppressReadReceipts() {
        return isGhostModeEnabled() && isGhostHideReadReceipts();
    }

    public static boolean suppressStoryViews() {
        return isGhostModeEnabled() && isGhostHideStoryViews();
    }

    // --- Copying & View-Once TTL media ---

    public static boolean isAllowProtectedCopy() {
        return getBool(KEY_ALLOW_PROTECTED_COPY, true);
    }

    public static void setAllowProtectedCopy(boolean v) {
        setBool(KEY_ALLOW_PROTECTED_COPY, v);
    }

    public static boolean isKeepViewOnceMedia() {
        return getBool(KEY_KEEP_VIEW_ONCE_MEDIA, true);
    }

    public static void setKeepViewOnceMedia(boolean v) {
        setBool(KEY_KEEP_VIEW_ONCE_MEDIA, v);
    }

    // --- Local Message Archive ---

    public static boolean isSaveDeletedMessages() {
        return getBool(KEY_SAVE_DELETED, true);
    }

    public static void setSaveDeletedMessages(boolean v) {
        setBool(KEY_SAVE_DELETED, v);
    }

    public static boolean isSaveEditHistory() {
        return getBool(KEY_SAVE_EDITS, true);
    }

    public static void setSaveEditHistory(boolean v) {
        setBool(KEY_SAVE_EDITS, v);
    }

    // --- Extra UI privacy ---

    public static boolean isHidePhoneNumber() {
        return getBool(KEY_HIDE_PHONE, false);
    }

    public static void setHidePhoneNumber(boolean v) {
        setBool(KEY_HIDE_PHONE, v);
    }

    public static boolean isShowUserIds() {
        return getBool(KEY_SHOW_USER_IDS, true);
    }

    public static void setShowUserIds(boolean v) {
        setBool(KEY_SHOW_USER_IDS, v);
    }

    // --- Built-in WS-Proxy (Flowseal/tg-ws-proxy compatible) ---

    public static boolean isWsProxyEnabled() {
        return getBool(KEY_WS_PROXY_ENABLED, false);
    }

    public static void setWsProxyEnabled(boolean v) {
        setBool(KEY_WS_PROXY_ENABLED, v);
    }

    public static int getWsProxyPort() {
        SharedPreferences p = getPrefs();
        return p != null ? p.getInt(KEY_WS_PROXY_PORT, 1443) : 1443;
    }

    public static void setWsProxyPort(int port) {
        SharedPreferences p = getPrefs();
        if (p != null) {
            p.edit().putInt(KEY_WS_PROXY_PORT, port).apply();
        }
    }

    public static String getOrCreateWsProxySecret() {
        SharedPreferences p = getPrefs();
        if (p != null) {
            String existing = p.getString(KEY_WS_PROXY_SECRET, null);
            if (existing != null && existing.length() == 32) {
                return existing;
            }
        }
        byte[] raw = new byte[16];
        new java.security.SecureRandom().nextBytes(raw);
        StringBuilder sb = new StringBuilder(32);
        for (byte b : raw) {
            sb.append(String.format(java.util.Locale.US, "%02x", b & 0xFF));
        }
        String secret = sb.toString();
        if (p != null) {
            p.edit().putString(KEY_WS_PROXY_SECRET, secret).apply();
        }
        return secret;
    }
}
