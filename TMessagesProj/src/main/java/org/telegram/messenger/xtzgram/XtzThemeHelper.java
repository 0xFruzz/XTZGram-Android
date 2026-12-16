package org.telegram.messenger.xtzgram;

import android.content.Context;

import org.telegram.messenger.ApplicationLoader;
import org.telegram.messenger.FileLog;
import org.telegram.ui.ActionBar.Theme;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;

public final class XtzThemeHelper {

    public static final String BERRY_PLUM_ASSET = "xtz_berry_plum.attheme";
    public static final String BERRY_PLUM_NAME = "XTZGram Berry Plum";

    private XtzThemeHelper() {
    }

    public static boolean applyBerryPlum() {
        try {
            Context ctx = ApplicationLoader.applicationContext;
            if (ctx == null) {
                return false;
            }
            File outDir = ApplicationLoader.getFilesDirFixed();
            File outFile = new File(outDir, BERRY_PLUM_ASSET);
            try (InputStream in = ctx.getAssets().open(BERRY_PLUM_ASSET);
                 FileOutputStream out = new FileOutputStream(outFile)) {
                byte[] buf = new byte[8192];
                int n;
                while ((n = in.read(buf)) > 0) {
                    out.write(buf, 0, n);
                }
            }
            Theme.ThemeInfo info = Theme.applyThemeFile(outFile, BERRY_PLUM_NAME, null, false);
            return info != null;
        } catch (Throwable t) {
            FileLog.e("XtzThemeHelper: failed to apply Berry Plum", t);
            return false;
        }
    }

    public static void resetToDefaultDark() {
        try {
            Theme.ThemeInfo night = Theme.getTheme("Night");
            if (night != null) {
                Theme.applyTheme(night, false);
            }
        } catch (Throwable t) {
            FileLog.e("XtzThemeHelper: failed to reset theme", t);
        }
    }
}
