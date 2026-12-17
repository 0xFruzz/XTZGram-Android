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

    public static final String KEY_STREAMER_MODE = "streamer_mode";
    public static final String KEY_TIME_WITH_SECONDS = "time_with_seconds";
    public static final String KEY_DISABLE_NUMBER_ROUNDING = "disable_number_rounding";
    public static final String KEY_HIDE_STORIES = "hide_stories";
    public static final String KEY_HIDE_SPONSORED = "hide_sponsored";
    public static final String KEY_SHOW_MESSAGE_DETAILS = "show_message_details";
    public static final String KEY_SHOW_REPEAT_ACTION = "show_repeat_action";
    public static final String KEY_SHOW_REG_DATE = "show_reg_date";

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

    public static boolean effectiveHidePhone() {
        return isHidePhoneNumber() || isStreamerMode();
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

    // --- Phase 3 Desktop parity toggles ---

    public static boolean isStreamerMode() {
        return getBool(KEY_STREAMER_MODE, false);
    }

    public static void setStreamerMode(boolean v) {
        setBool(KEY_STREAMER_MODE, v);
    }

    public static boolean isTimeWithSeconds() {
        return getBool(KEY_TIME_WITH_SECONDS, false);
    }

    public static void setTimeWithSeconds(boolean v) {
        setBool(KEY_TIME_WITH_SECONDS, v);
    }

    public static boolean isDisableNumberRounding() {
        return getBool(KEY_DISABLE_NUMBER_ROUNDING, false);
    }

    public static void setDisableNumberRounding(boolean v) {
        setBool(KEY_DISABLE_NUMBER_ROUNDING, v);
    }

    public static boolean isHideStories() {
        return getBool(KEY_HIDE_STORIES, false);
    }

    public static void setHideStories(boolean v) {
        setBool(KEY_HIDE_STORIES, v);
    }

    public static boolean isHideSponsored() {
        return getBool(KEY_HIDE_SPONSORED, true);
    }

    public static void setHideSponsored(boolean v) {
        setBool(KEY_HIDE_SPONSORED, v);
    }

    public static boolean isShowMessageDetails() {
        return getBool(KEY_SHOW_MESSAGE_DETAILS, true);
    }

    public static void setShowMessageDetails(boolean v) {
        setBool(KEY_SHOW_MESSAGE_DETAILS, v);
    }

    public static boolean isShowRepeatAction() {
        return getBool(KEY_SHOW_REPEAT_ACTION, false);
    }

    public static void setShowRepeatAction(boolean v) {
        setBool(KEY_SHOW_REPEAT_ACTION, v);
    }

    public static boolean isShowRegDate() {
        return getBool(KEY_SHOW_REG_DATE, true);
    }

    public static void setShowRegDate(boolean v) {
        setBool(KEY_SHOW_REG_DATE, v);
    }

    public static String displayId(long id) {
        String raw = String.valueOf(id);
        if (isStreamerMode() && raw.length() > 4) {
            return raw.substring(0, 2) + "••••" + raw.substring(raw.length() - 2);
        }
        return raw;
    }

    public static String formatTimeWithSeconds(int timestampSeconds) {
        java.text.SimpleDateFormat sdf = new java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.US);
        return sdf.format(new java.util.Date((long) timestampSeconds * 1000L));
    }

    public static String estimateRegistrationDate(long userId, boolean ru) {
        if (userId <= 0) {
            return null;
        }
        final long[] ids = {
            1_000_000L, 50_000_000L, 100_000_000L, 200_000_000L, 350_000_000L,
            500_000_000L, 750_000_000L, 1_000_000_000L, 1_500_000_000L, 2_000_000_000L,
            5_000_000_000L, 5_500_000_000L, 6_000_000_000L, 6_800_000_000L,
            7_500_000_000L, 8_200_000_000L, 9_000_000_000L
        };
        final int[] months = {
            2013 * 12 + 8, 2014 * 12 + 6, 2015 * 12 + 4, 2016 * 12 + 2, 2017 * 12 + 1,
            2017 * 12 + 11, 2018 * 12 + 11, 2019 * 12 + 10, 2020 * 12 + 11, 2021 * 12 + 9,
            2022 * 12 + 1, 2022 * 12 + 9, 2023 * 12 + 5, 2024 * 12 + 1,
            2024 * 12 + 10, 2025 * 12 + 8, 2026 * 12 + 6
        };
        int monthIndex = months[months.length - 1];
        if (userId <= ids[0]) {
            monthIndex = months[0];
        } else {
            for (int i = 0; i < ids.length - 1; i++) {
                if (userId >= ids[i] && userId <= ids[i + 1]) {
                    double t = (double) (userId - ids[i]) / (double) Math.max(1L, ids[i + 1] - ids[i]);
                    monthIndex = months[i] + (int) Math.round((months[i + 1] - months[i]) * t);
                    break;
                }
            }
        }
        int year = (monthIndex - 1) / 12;
        int month = ((monthIndex - 1) % 12) + 1;
        String[] ruNames = {"янв", "фев", "мар", "апр", "май", "июн", "июл", "авг", "сен", "окт", "ноя", "дек"};
        String[] enNames = {"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
        return "~" + (ru ? ruNames[month - 1] : enNames[month - 1]) + " " + year;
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
