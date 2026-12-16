package org.telegram.ui.xtzgram;

import android.view.View;

import org.telegram.messenger.LocaleController;
import org.telegram.messenger.xtzgram.XtzConfig;
import org.telegram.messenger.xtzgram.XtzMessageArchive;
import org.telegram.ui.ActionBar.AlertDialog;
import org.telegram.ui.Components.BulletinFactory;
import org.telegram.ui.Components.UItem;
import org.telegram.ui.Components.UniversalAdapter;
import org.telegram.ui.Components.UniversalFragment;

import java.util.ArrayList;

public class XtzSettingsActivity extends UniversalFragment {

    private static final int ID_GHOST_MASTER = 1;
    private static final int ID_GHOST_ONLINE = 2;
    private static final int ID_GHOST_ACTIVITY = 3;
    private static final int ID_GHOST_READ = 4;
    private static final int ID_GHOST_STORIES = 5;

    private static final int ID_PROTECTED_COPY = 10;
    private static final int ID_KEEP_VIEW_ONCE = 11;
    private static final int ID_HIDE_PHONE = 12;
    private static final int ID_SHOW_IDS = 13;

    private static final int ID_SAVE_DELETED = 20;
    private static final int ID_SAVE_EDITS = 21;
    private static final int ID_OPEN_ARCHIVE = 22;
    private static final int ID_CLEAR_ARCHIVE = 23;

    private static boolean isRu() {
        try {
            LocaleController.LocaleInfo info = LocaleController.getInstance().getCurrentLocaleInfo();
            if (info != null && info.pluralLangCode != null && info.pluralLangCode.startsWith("ru")) {
                return true;
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    private static String tr(String ru, String en) {
        return isRu() ? ru : en;
    }

    @Override
    protected CharSequence getTitle() {
        return "XTZGram";
    }

    @Override
    public void onResume() {
        super.onResume();
        if (listView != null && listView.adapter != null) {
            listView.adapter.update(true);
        }
    }

    @Override
    protected void fillItems(ArrayList<UItem> items, UniversalAdapter adapter) {
        final boolean ghostOn = XtzConfig.isGhostModeEnabled();

        items.add(UItem.asHeader(tr("Режим призрака", "Ghost Mode")));
        items.add(UItem.asCheck(ID_GHOST_MASTER, tr("Включить режим призрака", "Enable Ghost Mode"))
            .setChecked(ghostOn));
        items.add(UItem.asCheck(ID_GHOST_ONLINE, tr("Скрывать статус «В сети»", "Hide Online Status"))
            .setChecked(XtzConfig.isGhostHideOnline())
            .setEnabled(ghostOn));
        items.add(UItem.asCheck(ID_GHOST_ACTIVITY, tr("Скрывать набор текста и запись", "Hide Typing & Recording"))
            .setChecked(XtzConfig.isGhostHideActivity())
            .setEnabled(ghostOn));
        items.add(UItem.asCheck(ID_GHOST_READ, tr("Не отправлять прочтение сообщений", "Suppress Read Receipts"))
            .setChecked(XtzConfig.isGhostHideReadReceipts())
            .setEnabled(ghostOn));
        items.add(UItem.asCheck(ID_GHOST_STORIES, tr("Не отправлять просмотр историй", "Suppress Story Views"))
            .setChecked(XtzConfig.isGhostHideStoryViews())
            .setEnabled(ghostOn));
        items.add(UItem.asShadow(tr(
            "Подавляет отправку выбранных сигналов на сервер Telegram. Просмотры каналов отправляются без увеличения счётчика.",
            "Suppresses selected activity and read signals to Telegram servers. Channel views are sent with increment=false."
        )));

        items.add(UItem.asHeader(tr("Приватность и медиа", "Privacy & Media")));
        items.add(UItem.asCheck(ID_PROTECTED_COPY, tr("Копировать из защищённых чатов", "Allow Copying Protected Content"))
            .setChecked(XtzConfig.isAllowProtectedCopy()));
        items.add(UItem.asCheck(ID_KEEP_VIEW_ONCE, tr("Сохранять одноразовые медиа (TTL)", "Keep View-Once Media (TTL)"))
            .setChecked(XtzConfig.isKeepViewOnceMedia()));
        items.add(UItem.asCheck(ID_HIDE_PHONE, tr("Скрывать номер телефона", "Hide Phone Number"))
            .setChecked(XtzConfig.isHidePhoneNumber()));
        items.add(UItem.asCheck(ID_SHOW_IDS, tr("Показывать ID пользователей", "Show User IDs"))
            .setChecked(XtzConfig.isShowUserIds()));
        items.add(UItem.asShadow(tr(
            "Одноразовые фото/видео/ГС не сгорают при просмотре на этом устройстве.",
            "View-once photos, videos and voice notes are kept locally without sending read-burn receipts."
        )));

        items.add(UItem.asHeader(tr("Локальный архив сообщений", "Local Message Archive")));
        items.add(UItem.asCheck(ID_SAVE_DELETED, tr("Сохранять удалённые сообщения", "Save Deleted Messages"))
            .setChecked(XtzConfig.isSaveDeletedMessages()));
        items.add(UItem.asCheck(ID_SAVE_EDITS, tr("Сохранять историю редактирования", "Save Edit History"))
            .setChecked(XtzConfig.isSaveEditHistory()));
        int count = XtzMessageArchive.getInstance(currentAccount).getCount();
        items.add(UItem.asButton(ID_OPEN_ARCHIVE,
            tr("Открыть локальную историю", "Open Local Message History"),
            String.valueOf(count)));
        items.add(UItem.asButton(ID_CLEAR_ARCHIVE,
            tr("Очистить архив этого аккаунта", "Clear Account Archive")).red());
        items.add(UItem.asShadow(tr(
            "XTZGram для Android от Fruzz • gram.xtzhub.tech\nАрхив хранится только локально на устройстве (до 5 000 записей на аккаунт).",
            "XTZGram for Android by Fruzz • gram.xtzhub.tech\nArchive is stored strictly locally on device (up to 5,000 entries per account)."
        )));
    }

    @Override
    protected void onClick(UItem item, View view, int position, float x, float y) {
        switch (item.id) {
            case ID_GHOST_MASTER:
                XtzConfig.setGhostModeEnabled(!XtzConfig.isGhostModeEnabled());
                listView.adapter.update(true);
                break;
            case ID_GHOST_ONLINE:
                XtzConfig.setGhostHideOnline(!XtzConfig.isGhostHideOnline());
                listView.adapter.update(true);
                break;
            case ID_GHOST_ACTIVITY:
                XtzConfig.setGhostHideActivity(!XtzConfig.isGhostHideActivity());
                listView.adapter.update(true);
                break;
            case ID_GHOST_READ:
                XtzConfig.setGhostHideReadReceipts(!XtzConfig.isGhostHideReadReceipts());
                listView.adapter.update(true);
                break;
            case ID_GHOST_STORIES:
                XtzConfig.setGhostHideStoryViews(!XtzConfig.isGhostHideStoryViews());
                listView.adapter.update(true);
                break;
            case ID_PROTECTED_COPY:
                XtzConfig.setAllowProtectedCopy(!XtzConfig.isAllowProtectedCopy());
                listView.adapter.update(true);
                break;
            case ID_KEEP_VIEW_ONCE:
                XtzConfig.setKeepViewOnceMedia(!XtzConfig.isKeepViewOnceMedia());
                listView.adapter.update(true);
                break;
            case ID_HIDE_PHONE:
                XtzConfig.setHidePhoneNumber(!XtzConfig.isHidePhoneNumber());
                listView.adapter.update(true);
                break;
            case ID_SHOW_IDS:
                XtzConfig.setShowUserIds(!XtzConfig.isShowUserIds());
                listView.adapter.update(true);
                break;
            case ID_SAVE_DELETED:
                XtzConfig.setSaveDeletedMessages(!XtzConfig.isSaveDeletedMessages());
                listView.adapter.update(true);
                break;
            case ID_SAVE_EDITS:
                XtzConfig.setSaveEditHistory(!XtzConfig.isSaveEditHistory());
                listView.adapter.update(true);
                break;
            case ID_OPEN_ARCHIVE:
                presentFragment(new XtzArchiveActivity());
                break;
            case ID_CLEAR_ARCHIVE:
                if (getParentActivity() == null) {
                    return;
                }
                new AlertDialog.Builder(getParentActivity(), getResourceProvider())
                    .setTitle(tr("Очистить архив?", "Clear local archive?"))
                    .setMessage(tr(
                        "Все сохранённые удалённые сообщения и история правок для этого аккаунта будут удалены.",
                        "All saved deleted messages and edit history for this account will be removed."
                    ))
                    .setPositiveButton(tr("Очистить", "Clear"), (d, w) -> {
                        XtzMessageArchive.getInstance(currentAccount).clearAll();
                        listView.adapter.update(true);
                        BulletinFactory.of(this).createSimpleBulletin(
                            org.telegram.messenger.R.raw.ic_delete,
                            tr("Архив очищен", "Archive cleared")
                        ).show();
                    })
                    .setNegativeButton(tr("Отмена", "Cancel"), null)
                    .show();
                break;
        }
    }

    @Override
    protected boolean onLongClick(UItem item, View view, int position, float x, float y) {
        return false;
    }
}
