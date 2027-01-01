package org.telegram.messenger.xtzgram;

import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.database.sqlite.SQLiteOpenHelper;
import android.text.TextUtils;

import org.telegram.messenger.ApplicationLoader;
import org.telegram.messenger.DialogObject;
import org.telegram.messenger.FileLog;
import org.telegram.messenger.MessagesController;
import org.telegram.messenger.UserConfig;
import org.telegram.messenger.UserObject;
import org.telegram.tgnet.TLRPC;
import org.telegram.tlgen.TLGen_Chat;
import org.telegram.tlgen.TLGen_User;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

public final class XtzMessageArchive {

    public static final int KIND_DELETED = 1;
    public static final int KIND_EDIT = 2;

    private static final int MAX_RECORDS = 5000;
    private static final int MAX_TEXT_LEN = 32768;

    private static final XtzMessageArchive[] INSTANCES = new XtzMessageArchive[UserConfig.MAX_ACCOUNT_COUNT];

    public static final class Entry {
        public final long id;
        public final long dialogId;
        public final int msgId;
        public final int kind;
        public final String senderName;
        public final String dialogTitle;
        public final String text;
        public final String mediaDesc;
        public final int originalDate;
        public final long savedAt;

        public Entry(long id, long dialogId, int msgId, int kind,
                     String senderName, String dialogTitle, String text,
                     String mediaDesc, int originalDate, long savedAt) {
            this.id = id;
            this.dialogId = dialogId;
            this.msgId = msgId;
            this.kind = kind;
            this.senderName = senderName != null ? senderName : "";
            this.dialogTitle = dialogTitle != null ? dialogTitle : "";
            this.text = text != null ? text : "";
            this.mediaDesc = mediaDesc != null ? mediaDesc : "";
            this.originalDate = originalDate;
            this.savedAt = savedAt;
        }
    }

    private static final class DbHelper extends SQLiteOpenHelper {
        private static final int DB_VERSION = 1;

        DbHelper(Context context, int account) {
            super(context, "xtz_archive_" + account + ".db", null, DB_VERSION);
        }

        @Override
        public void onCreate(SQLiteDatabase db) {
            db.execSQL(
                "CREATE TABLE IF NOT EXISTS entries (" +
                "id INTEGER PRIMARY KEY AUTOINCREMENT," +
                "dialog_id INTEGER NOT NULL," +
                "msg_id INTEGER NOT NULL," +
                "kind INTEGER NOT NULL," +
                "sender_name TEXT," +
                "dialog_title TEXT," +
                "text TEXT," +
                "media_desc TEXT," +
                "original_date INTEGER," +
                "saved_at INTEGER NOT NULL" +
                ")"
            );
            db.execSQL("CREATE INDEX IF NOT EXISTS idx_entries_msg ON entries(dialog_id, msg_id, kind)");
            db.execSQL("CREATE INDEX IF NOT EXISTS idx_entries_saved ON entries(saved_at DESC)");
        }

        @Override
        public void onUpgrade(SQLiteDatabase db, int oldVersion, int newVersion) {
            // Schema v1
        }
    }

    private final int currentAccount;
    private DbHelper helper;
    private final Object indexLock = new Object();
    private boolean indexLoaded = false;
    private final Set<String> deletedKeys = new HashSet<>();
    private final Map<String, Integer> editCounts = new HashMap<>();

    private static String msgKey(long dialogId, int msgId) {
        return dialogId + ":" + msgId;
    }

    private void ensureIndexLoaded() {
        if (indexLoaded) {
            return;
        }
        synchronized (indexLock) {
            if (indexLoaded) {
                return;
            }
            indexLoaded = true;
            try {
                SQLiteDatabase db = getDb();
                if (db == null) {
                    return;
                }
                try (Cursor c = db.rawQuery("SELECT dialog_id, msg_id, kind FROM entries", null)) {
                    while (c.moveToNext()) {
                        String key = msgKey(c.getLong(0), c.getInt(1));
                        int kind = c.getInt(2);
                        if (kind == KIND_DELETED) {
                            deletedKeys.add(key);
                        } else if (kind == KIND_EDIT) {
                            Integer prev = editCounts.get(key);
                            editCounts.put(key, prev == null ? 1 : prev + 1);
                        }
                    }
                }
            } catch (Throwable ignored) {
            }
        }
    }

    public boolean isDeleted(long dialogId, int msgId) {
        ensureIndexLoaded();
        synchronized (indexLock) {
            return deletedKeys.contains(msgKey(dialogId, msgId));
        }
    }

    public int getEditCount(long dialogId, int msgId) {
        ensureIndexLoaded();
        synchronized (indexLock) {
            Integer v = editCounts.get(msgKey(dialogId, msgId));
            return v != null ? v : 0;
        }
    }

    public synchronized List<Entry> getEditHistory(long dialogId, int msgId) {
        List<Entry> result = new ArrayList<>();
        try {
            SQLiteDatabase db = getDb();
            if (db == null) {
                return result;
            }
            try (Cursor c = db.rawQuery(
                "SELECT id, dialog_id, msg_id, kind, sender_name, dialog_title, text, media_desc, original_date, saved_at " +
                "FROM entries WHERE dialog_id = ? AND msg_id = ? AND kind = ? ORDER BY id DESC LIMIT 50",
                new String[]{String.valueOf(dialogId), String.valueOf(msgId), String.valueOf(KIND_EDIT)}
            )) {
                while (c.moveToNext()) {
                    result.add(new Entry(
                        c.getLong(0), c.getLong(1), c.getInt(2), c.getInt(3),
                        c.getString(4), c.getString(5), c.getString(6), c.getString(7),
                        c.getInt(8), c.getLong(9)
                    ));
                }
            }
        } catch (Throwable e) {
            FileLog.e(e);
        }
        return result;
    }

    private XtzMessageArchive(int account) {
        this.currentAccount = account;
    }

    public static XtzMessageArchive getInstance(int account) {
        if (account < 0 || account >= INSTANCES.length) {
            account = 0;
        }
        XtzMessageArchive inst = INSTANCES[account];
        if (inst == null) {
            synchronized (INSTANCES) {
                inst = INSTANCES[account];
                if (inst == null) {
                    inst = new XtzMessageArchive(account);
                    INSTANCES[account] = inst;
                }
            }
        }
        return inst;
    }

    private synchronized SQLiteDatabase getDb() {
        if (helper == null) {
            Context ctx = ApplicationLoader.applicationContext;
            if (ctx == null) {
                return null;
            }
            helper = new DbHelper(ctx, currentAccount);
        }
        return helper.getWritableDatabase();
    }

    public void recordDeleted(long dialogId, TLRPC.Message message) {
        if (!XtzConfig.isSaveDeletedMessages() || message == null || message instanceof TLRPC.TL_messageEmpty || message instanceof TLRPC.TL_messageService) {
            return;
        }
        String text = clamp(message.message);
        String mediaDesc = describeMedia(message.media);
        if (TextUtils.isEmpty(text) && TextUtils.isEmpty(mediaDesc)) {
            return;
        }
        ensureIndexLoaded();
        synchronized (indexLock) {
            deletedKeys.add(msgKey(dialogId, message.id));
        }
        insertEntry(dialogId, message.id, KIND_DELETED, resolveSender(dialogId, message), resolveDialogTitle(dialogId), text, mediaDesc, message.date);
    }

    public void recordEdit(long dialogId, TLRPC.Message oldMessage, TLRPC.Message newMessage) {
        if (!XtzConfig.isSaveEditHistory() || oldMessage == null || newMessage == null) {
            return;
        }
        if (oldMessage instanceof TLRPC.TL_messageEmpty || oldMessage instanceof TLRPC.TL_messageService) {
            return;
        }
        String oldText = clamp(oldMessage.message);
        String newText = clamp(newMessage.message);
        if (TextUtils.equals(oldText, newText)) {
            return;
        }
        String mediaDesc = describeMedia(oldMessage.media);
        if (TextUtils.isEmpty(oldText) && TextUtils.isEmpty(mediaDesc)) {
            return;
        }
        ensureIndexLoaded();
        synchronized (indexLock) {
            String key = msgKey(dialogId, oldMessage.id);
            Integer prev = editCounts.get(key);
            editCounts.put(key, prev == null ? 1 : prev + 1);
        }
        insertEntry(dialogId, oldMessage.id, KIND_EDIT, resolveSender(dialogId, oldMessage), resolveDialogTitle(dialogId), oldText, mediaDesc, oldMessage.date);
    }

    private synchronized void insertEntry(long dialogId, int msgId, int kind,
                                          String senderName, String dialogTitle,
                                          String text, String mediaDesc, int originalDate) {
        try {
            SQLiteDatabase db = getDb();
            if (db == null) {
                return;
            }
            // Deduplicate identical consecutive snapshot for the same message
            try (Cursor c = db.rawQuery(
                "SELECT text, media_desc FROM entries WHERE dialog_id = ? AND msg_id = ? AND kind = ? ORDER BY id DESC LIMIT 1",
                new String[]{String.valueOf(dialogId), String.valueOf(msgId), String.valueOf(kind)}
            )) {
                if (c.moveToFirst()) {
                    String prevText = c.getString(0);
                    String prevMedia = c.getString(1);
                    if (TextUtils.equals(prevText, text) && TextUtils.equals(prevMedia, mediaDesc)) {
                        return;
                    }
                }
            }

            ContentValues cv = new ContentValues();
            cv.put("dialog_id", dialogId);
            cv.put("msg_id", msgId);
            cv.put("kind", kind);
            cv.put("sender_name", senderName);
            cv.put("dialog_title", dialogTitle);
            cv.put("text", text);
            cv.put("media_desc", mediaDesc);
            cv.put("original_date", originalDate);
            cv.put("saved_at", System.currentTimeMillis());
            db.insert("entries", null, cv);

            // Prune oldest records above MAX_RECORDS
            db.execSQL(
                "DELETE FROM entries WHERE id NOT IN (SELECT id FROM entries ORDER BY id DESC LIMIT " + MAX_RECORDS + ")"
            );
        } catch (Throwable e) {
            FileLog.e(e);
        }
    }

    public synchronized List<Entry> search(String query, int limit) {
        List<Entry> result = new ArrayList<>();
        try {
            SQLiteDatabase db = getDb();
            if (db == null) {
                return result;
            }
            String q = query != null ? query.trim() : "";
            String sql;
            String[] args;
            if (q.isEmpty()) {
                sql = "SELECT id, dialog_id, msg_id, kind, sender_name, dialog_title, text, media_desc, original_date, saved_at FROM entries ORDER BY id DESC LIMIT ?";
                args = new String[]{String.valueOf(limit)};
            } else {
                String like = "%" + q + "%";
                sql = "SELECT id, dialog_id, msg_id, kind, sender_name, dialog_title, text, media_desc, original_date, saved_at FROM entries " +
                      "WHERE text LIKE ? OR sender_name LIKE ? OR dialog_title LIKE ? OR media_desc LIKE ? " +
                      "ORDER BY id DESC LIMIT ?";
                args = new String[]{like, like, like, like, String.valueOf(limit)};
            }
            try (Cursor c = db.rawQuery(sql, args)) {
                while (c.moveToNext()) {
                    result.add(new Entry(
                        c.getLong(0), c.getLong(1), c.getInt(2), c.getInt(3),
                        c.getString(4), c.getString(5), c.getString(6),
                        c.getString(7), c.getInt(8), c.getLong(9)
                    ));
                }
            }
        } catch (Throwable e) {
            FileLog.e(e);
        }
        return result;
    }

    public synchronized int getCount() {
        try {
            SQLiteDatabase db = getDb();
            if (db == null) {
                return 0;
            }
            try (Cursor c = db.rawQuery("SELECT COUNT(*) FROM entries", null)) {
                if (c.moveToFirst()) {
                    return c.getInt(0);
                }
            }
        } catch (Throwable e) {
            FileLog.e(e);
        }
        return 0;
    }

    public synchronized void clearAll() {
        synchronized (indexLock) {
            deletedKeys.clear();
            editCounts.clear();
            indexLoaded = true;
        }
        try {
            SQLiteDatabase db = getDb();
            if (db != null) {
                db.delete("entries", null, null);
            }
        } catch (Throwable e) {
            FileLog.e(e);
        }
    }

    private String resolveDialogTitle(long dialogId) {
        try {
            MessagesController mc = MessagesController.getInstance(currentAccount);
            if (dialogId > 0) {
                TLGen_User u = mc.getUser(dialogId);
                if (u != null) {
                    return UserObject.getUserName(u);
                }
            } else if (dialogId < 0) {
                TLGen_Chat c = mc.getChat(-dialogId);
                if (c != null && !TextUtils.isEmpty(c.title)) {
                    return c.title;
                }
            }
        } catch (Throwable ignored) {
        }
        return "Chat " + dialogId;
    }

    private String resolveSender(long dialogId, TLRPC.Message message) {
        try {
            long fromId = message.from_id != null ? DialogObject.getPeerDialogId(message.from_id) : dialogId;
            if (fromId == 0) {
                fromId = dialogId;
            }
            MessagesController mc = MessagesController.getInstance(currentAccount);
            if (fromId > 0) {
                TLGen_User u = mc.getUser(fromId);
                if (u != null) {
                    return UserObject.getUserName(u);
                }
            } else if (fromId < 0) {
                TLGen_Chat c = mc.getChat(-fromId);
                if (c != null && !TextUtils.isEmpty(c.title)) {
                    return c.title;
                }
            }
        } catch (Throwable ignored) {
        }
        return "";
    }

    private static String describeMedia(TLRPC.MessageMedia media) {
        if (media == null || media instanceof TLRPC.TL_messageMediaEmpty) {
            return "";
        }
        if (media instanceof TLRPC.TL_messageMediaPhoto) {
            return "[Photo]";
        }
        if (media instanceof TLRPC.TL_messageMediaDocument) {
            return "[Media/File]";
        }
        if (media instanceof TLRPC.TL_messageMediaContact) {
            return "[Contact]";
        }
        if (media instanceof TLRPC.TL_messageMediaGeo || media instanceof TLRPC.TL_messageMediaGeoLive || media instanceof TLRPC.TL_messageMediaVenue) {
            return "[Location]";
        }
        if (media instanceof TLRPC.TL_messageMediaPoll) {
            return "[Poll]";
        }
        if (media instanceof TLRPC.TL_messageMediaWebPage) {
            return "[Link]";
        }
        if (media instanceof TLRPC.TL_messageMediaDice) {
            return "[Dice]";
        }
        return "[Attachment]";
    }

    private static String clamp(String s) {
        if (s == null) {
            return "";
        }
        return s.length() > MAX_TEXT_LEN ? s.substring(0, MAX_TEXT_LEN) : s;
    }
}
