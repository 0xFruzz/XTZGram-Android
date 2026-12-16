package org.telegram.ui.xtzgram;

import android.content.Context;
import android.text.TextUtils;
import android.view.View;
import android.widget.EditText;

import org.telegram.messenger.AndroidUtilities;
import org.telegram.messenger.LocaleController;
import org.telegram.messenger.R;
import org.telegram.messenger.xtzgram.XtzMessageArchive;
import org.telegram.ui.ActionBar.ActionBarMenu;
import org.telegram.ui.ActionBar.ActionBarMenuItem;
import org.telegram.ui.ActionBar.AlertDialog;
import org.telegram.ui.Components.BulletinFactory;
import org.telegram.ui.Components.UItem;
import org.telegram.ui.Components.UniversalAdapter;
import org.telegram.ui.Components.UniversalFragment;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;

public class XtzArchiveActivity extends UniversalFragment {

    private String searchQuery = "";
    private List<XtzMessageArchive.Entry> entries = new ArrayList<>();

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
        return tr("Локальная история", "Local Message History");
    }

    @Override
    public View createView(Context context) {
        View root = super.createView(context);
        if (actionBar != null) {
            ActionBarMenu menu = actionBar.createMenu();
            ActionBarMenuItem search = menu.addItem(1, R.drawable.outline_header_search)
                .setIsSearchField(true)
                .setActionBarMenuItemSearchListener(new ActionBarMenuItem.ActionBarMenuItemSearchListener() {
                    @Override
                    public void onSearchCollapse() {
                        searchQuery = "";
                        reload();
                    }

                    @Override
                    public void onTextChanged(EditText editText) {
                        searchQuery = editText.getText().toString();
                        reload();
                    }
                });
            search.setSearchFieldHint(tr("Поиск по архиву...", "Search archive..."));
        }
        reload();
        return root;
    }

    private void reload() {
        entries = XtzMessageArchive.getInstance(currentAccount).search(searchQuery, 200);
        if (listView != null && listView.adapter != null) {
            listView.adapter.update(true);
        }
    }

    @Override
    protected void fillItems(ArrayList<UItem> items, UniversalAdapter adapter) {
        if (entries.isEmpty()) {
            items.add(UItem.asShadow(tr(
                "Записей пока нет. Удалённые и изменённые сообщения появятся здесь автоматически.",
                "No entries yet. Deleted and edited messages will appear here automatically."
            )));
            return;
        }
        SimpleDateFormat fmt = new SimpleDateFormat("dd.MM HH:mm", Locale.getDefault());
        for (int i = 0; i < entries.size(); i++) {
            XtzMessageArchive.Entry e = entries.get(i);
            String badge = e.kind == XtzMessageArchive.KIND_DELETED
                ? tr("[Удалено] ", "[Deleted] ")
                : tr("[Правка] ", "[Edited] ");
            String title = badge + (!TextUtils.isEmpty(e.dialogTitle) ? e.dialogTitle : ("Chat " + e.dialogId));
            if (!TextUtils.isEmpty(e.senderName) && !e.senderName.equals(e.dialogTitle)) {
                title += " • " + e.senderName;
            }
            String body = !TextUtils.isEmpty(e.text) ? e.text : e.mediaDesc;
            if (!TextUtils.isEmpty(e.text) && !TextUtils.isEmpty(e.mediaDesc)) {
                body = e.mediaDesc + " " + e.text;
            }
            String preview = body.replace('\n', ' ');
            if (preview.length() > 60) {
                preview = preview.substring(0, 60) + "…";
            }
            String line = title + ": " + preview;
            String dateStr = fmt.format(new Date(e.savedAt));
            UItem row = UItem.asButton(i + 100, line, dateStr);
            row.object = e;
            items.add(row);
        }
    }

    @Override
    protected void onClick(UItem item, View view, int position, float x, float y) {
        if (!(item.object instanceof XtzMessageArchive.Entry) || getParentActivity() == null) {
            return;
        }
        XtzMessageArchive.Entry e = (XtzMessageArchive.Entry) item.object;
        SimpleDateFormat fmt = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.getDefault());
        String kindLabel = e.kind == XtzMessageArchive.KIND_DELETED
            ? tr("Удалённое сообщение", "Deleted Message")
            : tr("Предыдущая версия (правка)", "Previous Version (Edit)");
        StringBuilder sb = new StringBuilder();
        sb.append(tr("Чат: ", "Chat: ")).append(e.dialogTitle).append("\n");
        if (!TextUtils.isEmpty(e.senderName)) {
            sb.append(tr("Отправитель: ", "Sender: ")).append(e.senderName).append("\n");
        }
        sb.append(tr("Сохранено: ", "Saved: ")).append(fmt.format(new Date(e.savedAt))).append("\n");
        if (!TextUtils.isEmpty(e.mediaDesc)) {
            sb.append(tr("Медиа: ", "Media: ")).append(e.mediaDesc).append("\n");
        }
        if (!TextUtils.isEmpty(e.text)) {
            sb.append("\n").append(e.text);
        }
        final String copyText = !TextUtils.isEmpty(e.text) ? e.text : sb.toString();
        new AlertDialog.Builder(getParentActivity(), getResourceProvider())
            .setTitle(kindLabel)
            .setMessage(sb.toString())
            .setPositiveButton(tr("Копировать", "Copy"), (d, w) -> {
                AndroidUtilities.addToClipboard(copyText);
                BulletinFactory.of(this).createCopyBulletin(tr("Скопировано", "Copied")).show();
            })
            .setNegativeButton(tr("Закрыть", "Close"), null)
            .show();
    }

    @Override
    protected boolean onLongClick(UItem item, View view, int position, float x, float y) {
        return false;
    }
}
