package com.veil22.client;

import android.content.Context;
import android.content.res.Configuration;
import android.content.res.Resources;
import android.graphics.Color;
import android.graphics.Typeface;
import android.os.Build;

/**
 * Material 3 colour scheme + type scale, without AndroidX.
 *   1. Android 14+ system role colours (byte-identical to Pixel wallpaper scheme).
 *   2. Android 12–13 accent/neutral tonal palettes mapped onto M3 roles.
 *   3. Static Veil22 teal scheme (seed #4F8A92).
 */
final class M3Theme {
    final boolean dark;

    int primary, onPrimary, primaryContainer, onPrimaryContainer;
    int secondaryContainer, onSecondaryContainer;
    int tertiary;
    int error, errorContainer, onErrorContainer;
    int surface, onSurface, onSurfaceVariant;
    int surfaceContainer, surfaceContainerHigh, surfaceContainerHighest;
    int outline, outlineVariant;
    int inverseSurface, inverseOnSurface;

    // Extended semantic colours
    int success, successContainer, onSuccessContainer;
    int warn, warnContainer, onWarnContainer;

    private M3Theme(boolean dark) {
        this.dark = dark;
    }

    static boolean isNight(Context ctx, String mode) {
        if ("dark".equals(mode)) return true;
        if ("light".equals(mode)) return false;
        int m = ctx.getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK;
        return m == Configuration.UI_MODE_NIGHT_YES;
    }

    static boolean dynamicSupported() {
        return Build.VERSION.SDK_INT >= 31;
    }

    static M3Theme of(Context ctx, String themeMode, boolean wantDynamic) {
        boolean dark = isNight(ctx, themeMode);
        boolean dyn = wantDynamic && dynamicSupported();
        M3Theme t = new M3Theme(dark);
        boolean ok = false;
        if (dyn && Build.VERSION.SDK_INT >= 34) ok = t.loadSystemRoles(ctx);
        if (dyn && !ok) ok = t.loadTonalPalettes(ctx);
        if (!ok) t.loadStatic();
        t.loadExtended();
        return t;
    }

    // ------------------------------------------------------------------ 1. system roles (API 34+)

    private int sys(Context ctx, String name) {
        String full = "system_" + name + (dark ? "_dark" : "_light");
        int id = Resources.getSystem().getIdentifier(full, "color", "android");
        if (id == 0) throw new IllegalStateException(full);
        return ctx.getColor(id);
    }

    private boolean loadSystemRoles(Context c) {
        try {
            primary = sys(c, "primary");
            onPrimary = sys(c, "on_primary");
            primaryContainer = sys(c, "primary_container");
            onPrimaryContainer = sys(c, "on_primary_container");
            secondaryContainer = sys(c, "secondary_container");
            onSecondaryContainer = sys(c, "on_secondary_container");
            tertiary = sys(c, "tertiary");
            error = sys(c, "error");
            errorContainer = sys(c, "error_container");
            onErrorContainer = sys(c, "on_error_container");
            surface = sys(c, "surface");
            onSurface = sys(c, "on_surface");
            onSurfaceVariant = sys(c, "on_surface_variant");
            surfaceContainer = sys(c, "surface_container");
            surfaceContainerHigh = sys(c, "surface_container_high");
            surfaceContainerHighest = sys(c, "surface_container_highest");
            outline = sys(c, "outline");
            outlineVariant = sys(c, "outline_variant");
            inverseSurface = dark ? onSurface : blend(onSurface, surface, 0.12f);
            inverseOnSurface = surfaceContainer;
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    // ------------------------------------------------------------------ 2. tonal palettes (API 31–33)

    private int tonal(Context c, String pal, int tone, int fallback) {
        int id = Resources.getSystem().getIdentifier("system_" + pal + "_" + tone, "color", "android");
        if (id == 0) return fallback;
        try {
            return c.getColor(id);
        } catch (Exception e) {
            return fallback;
        }
    }

    private boolean loadTonalPalettes(Context c) {
        if (Resources.getSystem().getIdentifier("system_accent1_500", "color", "android") == 0) return false;
        int F = Color.MAGENTA;
        if (!dark) {
            primary = tonal(c, "accent1", 600, F);
            onPrimary = tonal(c, "accent1", 0, F);
            primaryContainer = tonal(c, "accent1", 100, F);
            onPrimaryContainer = tonal(c, "accent1", 900, F);
            secondaryContainer = tonal(c, "accent2", 100, F);
            onSecondaryContainer = tonal(c, "accent2", 900, F);
            tertiary = tonal(c, "accent3", 600, F);
            surface = tonal(c, "neutral1", 10, F);
            onSurface = tonal(c, "neutral1", 900, F);
            onSurfaceVariant = tonal(c, "neutral2", 700, F);
            surfaceContainer = tonal(c, "neutral1", 50, F);
            surfaceContainerHigh = blend(surfaceContainer, tonal(c, "neutral1", 100, F), 0.5f);
            surfaceContainerHighest = tonal(c, "neutral1", 100, F);
            outline = tonal(c, "neutral2", 500, F);
            outlineVariant = tonal(c, "neutral2", 200, F);
            inverseSurface = tonal(c, "neutral1", 800, F);
            inverseOnSurface = surfaceContainer;
        } else {
            primary = tonal(c, "accent1", 200, F);
            onPrimary = tonal(c, "accent1", 800, F);
            primaryContainer = tonal(c, "accent1", 700, F);
            onPrimaryContainer = tonal(c, "accent1", 100, F);
            secondaryContainer = tonal(c, "accent2", 700, F);
            onSecondaryContainer = tonal(c, "accent2", 100, F);
            tertiary = tonal(c, "accent3", 200, F);
            int n900 = tonal(c, "neutral1", 900, F);
            int n800 = tonal(c, "neutral1", 800, F);
            surface = blend(n900, Color.BLACK, 0.25f);
            onSurface = tonal(c, "neutral1", 100, F);
            onSurfaceVariant = tonal(c, "neutral2", 200, F);
            surfaceContainer = blend(n900, n800, 0.3f);
            surfaceContainerHigh = blend(n900, n800, 0.6f);
            surfaceContainerHighest = n800;
            outline = tonal(c, "neutral2", 400, F);
            outlineVariant = tonal(c, "neutral2", 700, F);
            inverseSurface = onSurface;
            inverseOnSurface = n800;
        }
        error = dark ? 0xFFFFB4AB : 0xFFBA1A1A;
        errorContainer = dark ? 0xFF93000A : 0xFFFFDAD6;
        onErrorContainer = dark ? 0xFFFFDAD6 : 0xFF410002;
        return true;
    }

    // ------------------------------------------------------------------ 3. static brand scheme

    private void loadStatic() {
        if (!dark) {
            primary = 0xFF006972; onPrimary = 0xFFFFFFFF; primaryContainer = 0xFF9EF0FB; onPrimaryContainer = 0xFF001F23;
            secondaryContainer = 0xFFCDE7EC; onSecondaryContainer = 0xFF051F23;
            tertiary = 0xFF525E7D;
            error = 0xFFBA1A1A; errorContainer = 0xFFFFDAD6; onErrorContainer = 0xFF410002;
            surface = 0xFFF5FAFB; onSurface = 0xFF171D1E; onSurfaceVariant = 0xFF3F484A;
            surfaceContainer = 0xFFE9EFF0; surfaceContainerHigh = 0xFFE3E9EA; surfaceContainerHighest = 0xFFDEE3E5;
            outline = 0xFF6F797A; outlineVariant = 0xFFBFC8CA;
            inverseSurface = 0xFF2B3133; inverseOnSurface = 0xFFECF2F3;
        } else {
            primary = 0xFF82D3DE; onPrimary = 0xFF00363C; primaryContainer = 0xFF004F56; onPrimaryContainer = 0xFF9EF0FB;
            secondaryContainer = 0xFF334B4F; onSecondaryContainer = 0xFFCDE7EC;
            tertiary = 0xFFBAC6EA;
            error = 0xFFFFB4AB; errorContainer = 0xFF93000A; onErrorContainer = 0xFFFFDAD6;
            surface = 0xFF0E1415; onSurface = 0xFFDEE3E5; onSurfaceVariant = 0xFFBFC8CA;
            surfaceContainer = 0xFF1B2122; surfaceContainerHigh = 0xFF252B2C; surfaceContainerHighest = 0xFF303637;
            outline = 0xFF899294; outlineVariant = 0xFF3F484A;
            inverseSurface = 0xFFDEE3E5; inverseOnSurface = 0xFF2B3133;
        }
    }

    private void loadExtended() {
        if (!dark) {
            success = 0xFF146C2E; successContainer = 0xFFA6F4AE; onSuccessContainer = 0xFF002109;
            warn = 0xFF7C5800; warnContainer = 0xFFFFDEA6; onWarnContainer = 0xFF271900;
        } else {
            success = 0xFF8AD794; successContainer = 0xFF005321; onSuccessContainer = 0xFFA6F4AE;
            warn = 0xFFF5BD48; warnContainer = 0xFF5E4200; onWarnContainer = 0xFFFFDEA6;
        }
    }

    // ------------------------------------------------------------------ helpers

    static int blend(int a, int b, float t) {
        float u = 1f - t;
        return Color.argb(
                Math.round(Color.alpha(a) * u + Color.alpha(b) * t),
                Math.round(Color.red(a) * u + Color.red(b) * t),
                Math.round(Color.green(a) * u + Color.green(b) * t),
                Math.round(Color.blue(a) * u + Color.blue(b) * t));
    }

    /** M3 state layer: overlay colour at the given opacity. */
    static int alpha(int color, float a) {
        return (color & 0x00FFFFFF) | (Math.round(255 * a) << 24);
    }

    /** Raw TCP handshake latency colour: green fast, amber ok, red slow / failed. */
    int latencyColor(int ms) {
        if (ms < 0) return error;
        if (ms < 250) return success;
        if (ms < 600) return warn;
        return error;
    }

    // ================================================================== Typography

    static final int DISPLAY_S = 0, HEADLINE_S = 1, TITLE_L = 2,
            TITLE_M = 3, TITLE_S = 4,
            BODY_L = 5, BODY_M = 6, BODY_S = 7,
            LABEL_L = 8, LABEL_M = 9, LABEL_S = 10;

    // size sp, line height sp, medium?, tracking em
    static final float[][] TYPE = {
            {36, 44, 0, 0}, {24, 32, 0, 0}, {22, 28, 0, 0},
            {16, 24, 1, 0.15f / 16}, {14, 20, 1, 0.1f / 14},
            {16, 24, 0, 0.5f / 16}, {14, 20, 0, 0.25f / 14}, {12, 16, 0, 0.4f / 12},
            {14, 20, 1, 0.1f / 14}, {12, 16, 1, 0.5f / 12}, {11, 16, 1, 0.5f / 11},
    };

    private static Typeface tfDisplay, tfText, tfTextMed;

    private static Typeface family(String name, String fallback) {
        Typeface t = Typeface.create(name, Typeface.NORMAL);
        if (t == null || t.equals(Typeface.DEFAULT)) t = Typeface.create(fallback, Typeface.NORMAL);
        return t;
    }

    static Typeface typeface(int role) {
        if (tfDisplay == null) {
            tfDisplay = family("google-sans", "sans-serif");
            tfText = family("google-sans-text", "sans-serif");
            tfTextMed = family("google-sans-text-medium", "sans-serif-medium");
        }
        if (role <= TITLE_L) return tfDisplay;
        return TYPE[role][2] > 0 ? tfTextMed : tfText;
    }

    static Typeface mono() {
        return Typeface.MONOSPACE;
    }
}
