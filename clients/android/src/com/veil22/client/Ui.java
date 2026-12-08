package com.veil22.client;

import android.content.Context;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.graphics.drawable.StateListDrawable;
import android.os.Build;
import android.text.InputType;
import android.text.TextUtils;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.HapticFeedbackConstants;
import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

/**
 * Material 3 component factory built on plain framework views.
 * Every measurement follows m3.material.io component specs (heights, paddings, radii, state layers).
 */
final class Ui {
    final Context ctx;
    final M3Theme t;
    private final float density;

    Ui(Context ctx, M3Theme t) {
        this.ctx = ctx;
        this.t = t;
        this.density = ctx.getResources().getDisplayMetrics().density;
    }

    int dp(float v) {
        return Math.round(v * density);
    }

    static final ViewGroup.LayoutParams WRAP = new ViewGroup.LayoutParams(-2, -2);

    // ================================================================== shapes & state layers

    GradientDrawable shape(int fill, float radiusDp) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(fill);
        g.setCornerRadius(dp(radiusDp));
        return g;
    }

    GradientDrawable shape(int fill, float radiusDp, int stroke, float strokeDp) {
        GradientDrawable g = shape(fill, radiusDp);
        if (strokeDp > 0) g.setStroke(Math.max(1, dp(strokeDp)), stroke);
        return g;
    }

    GradientDrawable shape(int fill, float tl, float tr, float br, float bl) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(fill);
        g.setCornerRadii(new float[]{dp(tl), dp(tl), dp(tr), dp(tr), dp(br), dp(br), dp(bl), dp(bl)});
        return g;
    }

    /** Ripple with M3 pressed state-layer opacity (10%) using the content colour. */
    Drawable ripple(Drawable content, int contentColor, float radiusDp) {
        GradientDrawable mask = shape(Color.WHITE, radiusDp);
        return new RippleDrawable(ColorStateList.valueOf(M3Theme.alpha(contentColor, 0.12f)), content, mask);
    }

    Drawable ripple(int fill, int contentColor, float radiusDp) {
        return ripple(shape(fill, radiusDp), contentColor, radiusDp);
    }

    Drawable rippleBorderless(int contentColor) {
        return new RippleDrawable(ColorStateList.valueOf(M3Theme.alpha(contentColor, 0.12f)), null, null);
    }

    // ================================================================== text & icons

    TextView text(CharSequence s, int role, int color) {
        TextView tv = new TextView(ctx);
        tv.setText(s);
        style(tv, role, color);
        return tv;
    }

    void style(TextView tv, int role, int color) {
        float[] spec = M3Theme.TYPE[role];
        tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, spec[0]);
        tv.setTypeface(M3Theme.typeface(role));
        tv.setLetterSpacing(spec[3]);
        tv.setTextColor(color);
        tv.setIncludeFontPadding(false);
        if (Build.VERSION.SDK_INT >= 28) {
            tv.setLineHeight(Math.round(TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, spec[1],
                    ctx.getResources().getDisplayMetrics())));
        }
    }

    TextView mono(CharSequence s, float sp, int color) {
        TextView tv = new TextView(ctx);
        tv.setText(s);
        tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, sp);
        tv.setTypeface(M3Theme.mono());
        tv.setTextColor(color);
        tv.setIncludeFontPadding(false);
        return tv;
    }

    TextView ellipsize(TextView tv, TextUtils.TruncateAt where) {
        tv.setSingleLine(true);
        tv.setEllipsize(where);
        return tv;
    }

    ImageView icon(int resId, float sizeDp, int color) {
        ImageView iv = new ImageView(ctx);
        iv.setImageResource(resId);
        iv.setImageTintList(ColorStateList.valueOf(color));
        iv.setScaleType(ImageView.ScaleType.FIT_CENTER);
        iv.setLayoutParams(new LinearLayout.LayoutParams(dp(sizeDp), dp(sizeDp)));
        return iv;
    }

    void tint(ImageView iv, int color) {
        iv.setImageTintList(ColorStateList.valueOf(color));
    }

    // ================================================================== layout helpers

    LinearLayout row() {
        LinearLayout l = new LinearLayout(ctx);
        l.setOrientation(LinearLayout.HORIZONTAL);
        l.setGravity(Gravity.CENTER_VERTICAL);
        return l;
    }

    LinearLayout col() {
        LinearLayout l = new LinearLayout(ctx);
        l.setOrientation(LinearLayout.VERTICAL);
        return l;
    }

    View space(float dpW, float dpH) {
        View v = new View(ctx);
        v.setLayoutParams(new LinearLayout.LayoutParams(dp(dpW), dp(dpH)));
        return v;
    }

    View flex() {
        View v = new View(ctx);
        v.setLayoutParams(new LinearLayout.LayoutParams(0, 1, 1f));
        return v;
    }

    LinearLayout.LayoutParams lp(int w, int h) {
        return new LinearLayout.LayoutParams(w, h);
    }

    LinearLayout.LayoutParams lpMatchWrap() {
        return new LinearLayout.LayoutParams(-1, -2);
    }

    LinearLayout.LayoutParams lpWeight(float w) {
        return new LinearLayout.LayoutParams(0, -2, w);
    }

    LinearLayout.LayoutParams margins(LinearLayout.LayoutParams p, float l, float tp, float r, float b) {
        p.setMargins(dp(l), dp(tp), dp(r), dp(b));
        return p;
    }

    View divider(float insetStartDp) {
        View v = new View(ctx);
        v.setBackgroundColor(t.outlineVariant);
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(-1, Math.max(1, dp(1)));
        p.leftMargin = dp(insetStartDp);
        v.setLayoutParams(p);
        return v;
    }

    // ================================================================== cards

    /** Filled card (surfaceContainerHighest per M3 spec; we use surfaceContainer for softer pages). */
    LinearLayout card(int fill, float radiusDp, float padDp) {
        LinearLayout c = col();
        c.setBackground(shape(fill, radiusDp));
        int p = dp(padDp);
        c.setPadding(p, p, p, p);
        return c;
    }

    LinearLayout outlinedCard(float radiusDp, float padDp) {
        LinearLayout c = col();
        c.setBackground(shape(t.surface, radiusDp, t.outlineVariant, 1));
        int p = dp(padDp);
        c.setPadding(p, p, p, p);
        return c;
    }

    void clickable(View v, int fill, int content, float radiusDp, View.OnClickListener l) {
        v.setBackground(ripple(fill, content, radiusDp));
        v.setClickable(true);
        v.setFocusable(true);
        v.setOnClickListener(l);
    }

    // ================================================================== buttons

    static final int BTN_FILLED = 0, BTN_TONAL = 1, BTN_OUTLINED = 2, BTN_TEXT = 3, BTN_ELEVATED = 4;

    LinearLayout button(String label, int iconRes, int kind, View.OnClickListener l) {
        int fill, fg;
        switch (kind) {
            case BTN_FILLED: fill = t.primary; fg = t.onPrimary; break;
            case BTN_TONAL: fill = t.secondaryContainer; fg = t.onSecondaryContainer; break;
            case BTN_ELEVATED: fill = t.surfaceContainerLow; fg = t.primary; break;
            default: fill = Color.TRANSPARENT; fg = t.primary; break;
        }
        LinearLayout b = row();
        b.setGravity(Gravity.CENTER);
        b.setMinimumHeight(dp(40));
        int padStart = iconRes != 0 ? (kind == BTN_TEXT ? 12 : 16) : (kind == BTN_TEXT ? 12 : 24);
        int padEnd = kind == BTN_TEXT ? (iconRes != 0 ? 16 : 12) : 24;
        b.setPadding(dp(padStart), 0, dp(padEnd), 0);
        Drawable bg = kind == BTN_OUTLINED ? shape(Color.TRANSPARENT, 20, t.outlineVariant, 1) : shape(fill, 20);
        b.setBackground(ripple(bg, fg, 20));
        if (iconRes != 0) {
            ImageView iv = icon(iconRes, 18, fg);
            b.addView(iv);
            b.addView(space(8, 1));
        }
        TextView tv = text(label, M3Theme.LABEL_L, fg);
        tv.setSingleLine(true);
        b.addView(tv);
        b.setClickable(true);
        b.setFocusable(true);
        b.setOnClickListener(v -> {
            v.performHapticFeedback(HapticFeedbackConstants.CONTEXT_CLICK);
            if (l != null) l.onClick(v);
        });
        b.setTag(tv);
        return b;
    }

    /** 48dp touch target, 40dp visual container. kind: 0 standard, 1 filled tonal, 2 filled. */
    FrameLayout iconButton(int iconRes, int kind, String desc, View.OnClickListener l) {
        FrameLayout f = new FrameLayout(ctx);
        f.setLayoutParams(new LinearLayout.LayoutParams(dp(48), dp(48)));
        int fill = kind == 1 ? t.secondaryContainer : kind == 2 ? t.primary : Color.TRANSPARENT;
        int fg = kind == 1 ? t.onSecondaryContainer : kind == 2 ? t.onPrimary : t.onSurfaceVariant;
        View bg = new View(ctx);
        bg.setBackground(ripple(fill, fg, 20));
        FrameLayout.LayoutParams bp = new FrameLayout.LayoutParams(dp(40), dp(40), Gravity.CENTER);
        f.addView(bg, bp);
        ImageView iv = new ImageView(ctx);
        iv.setImageResource(iconRes);
        iv.setImageTintList(ColorStateList.valueOf(fg));
        f.addView(iv, new FrameLayout.LayoutParams(dp(24), dp(24), Gravity.CENTER));
        f.setContentDescription(desc);
        f.setClickable(true);
        f.setFocusable(true);
        f.setOnClickListener(v -> {
            bg.setPressed(true);
            bg.postDelayed(() -> bg.setPressed(false), 120);
            v.performHapticFeedback(HapticFeedbackConstants.CONTEXT_CLICK);
            if (l != null) l.onClick(v);
        });
        f.setTag(iv);
        return f;
    }

    /** Extended FAB: 56dp tall, 16dp radius, primaryContainer. */
    LinearLayout extendedFab(String label, int iconRes, View.OnClickListener l) {
        LinearLayout b = row();
        b.setGravity(Gravity.CENTER);
        b.setMinimumHeight(dp(56));
        b.setPadding(dp(16), 0, dp(20), 0);
        b.setBackground(ripple(t.primaryContainer, t.onPrimaryContainer, 16));
        b.setElevation(dp(3));
        b.addView(icon(iconRes, 24, t.onPrimaryContainer));
        b.addView(space(12, 1));
        b.addView(text(label, M3Theme.LABEL_L, t.onPrimaryContainer));
        b.setClickable(true);
        b.setFocusable(true);
        b.setOnClickListener(v -> {
            v.performHapticFeedback(HapticFeedbackConstants.CONTEXT_CLICK);
            l.onClick(v);
        });
        return b;
    }

    // ================================================================== chips

    /** Assist / filter chip: 32dp tall, 8dp radius. */
    TextView chip(String label, boolean selected, View.OnClickListener l) {
        TextView c = text(label, M3Theme.LABEL_L, selected ? t.onSecondaryContainer : t.onSurfaceVariant);
        c.setGravity(Gravity.CENTER);
        c.setMinHeight(dp(32));
        c.setPadding(dp(selected ? 8 : 16), 0, dp(16), 0);
        styleChip(c, selected);
        if (l != null) {
            c.setClickable(true);
            c.setOnClickListener(v -> {
                v.performHapticFeedback(HapticFeedbackConstants.CONTEXT_CLICK);
                l.onClick(v);
            });
        }
        return c;
    }

    void styleChip(TextView c, boolean selected) {
        int fg = selected ? t.onSecondaryContainer : t.onSurfaceVariant;
        c.setTextColor(fg);
        Drawable bg = selected ? shape(t.secondaryContainer, 8) : shape(Color.TRANSPARENT, 8, t.outlineVariant, 1);
        c.setBackground(ripple(bg, fg, 8));
        if (selected) {
            Drawable ck = ctx.getDrawable(R.drawable.ms_check).mutate();
            ck.setTint(fg);
            ck.setBounds(0, 0, dp(18), dp(18));
            c.setCompoundDrawablesRelative(ck, null, null, null);
            c.setCompoundDrawablePadding(dp(8));
            c.setPadding(dp(8), 0, dp(16), 0);
        } else {
            c.setCompoundDrawablesRelative(null, null, null, null);
            c.setPadding(dp(16), 0, dp(16), 0);
        }
    }

    /** Small tonal status pill (not an M3 component per se; used like a badge with label). */
    TextView pill(String label, int fg, int bg) {
        TextView p = text(label, M3Theme.LABEL_M, fg);
        p.setGravity(Gravity.CENTER);
        p.setPadding(dp(10), dp(4), dp(10), dp(4));
        p.setBackground(shape(bg, 99));
        p.setSingleLine(true);
        return p;
    }

    void stylePill(TextView p, String label, int fg, int bg) {
        p.setText(label);
        p.setTextColor(fg);
        p.setBackground(shape(bg, 99));
    }

    // ================================================================== segmented button

    interface OnPick {
        void pick(int idx);
    }

    final class Segmented {
        final LinearLayout view;
        final TextView[] items;
        int selected = -1;
        private final OnPick cb;

        Segmented(String[] labels, OnPick cb) {
            this.cb = cb;
            view = row();
            view.setMinimumHeight(dp(40));
            items = new TextView[labels.length];
            for (int i = 0; i < labels.length; i++) {
                final int idx = i;
                TextView tv = text(labels[i], M3Theme.LABEL_L, t.onSurface);
                tv.setGravity(Gravity.CENTER);
                tv.setSingleLine(true);
                tv.setMinHeight(dp(40));
                tv.setPadding(dp(8), 0, dp(8), 0);
                tv.setClickable(true);
                tv.setOnClickListener(v -> {
                    if (selected == idx) return;
                    v.performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK);
                    setSelected(idx);
                    if (this.cb != null) this.cb.pick(idx);
                });
                LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(0, dp(40), 1f);
                if (i > 0) p.leftMargin = -Math.max(1, dp(1));
                view.addView(tv, p);
                items[i] = tv;
            }
            restyle();
        }

        void setSelected(int idx) {
            selected = idx;
            restyle();
        }

        private void restyle() {
            int n = items.length;
            for (int i = 0; i < n; i++) {
                boolean on = i == selected;
                float l = i == 0 ? 20 : 0, r = i == n - 1 ? 20 : 0;
                GradientDrawable g = shape(on ? t.secondaryContainer : Color.TRANSPARENT, l, r, r, l);
                g.setStroke(Math.max(1, dp(1)), t.outline);
                int fg = on ? t.onSecondaryContainer : t.onSurface;
                items[i].setTextColor(fg);
                items[i].setBackground(new RippleDrawable(ColorStateList.valueOf(M3Theme.alpha(fg, 0.12f)), g, null));
                if (on) {
                    Drawable ck = ctx.getDrawable(R.drawable.ms_check).mutate();
                    ck.setTint(fg);
                    ck.setBounds(0, 0, dp(18), dp(18));
                    items[i].setCompoundDrawablesRelative(ck, null, null, null);
                    items[i].setCompoundDrawablePadding(dp(6));
                } else {
                    items[i].setCompoundDrawablesRelative(null, null, null, null);
                }
            }
        }
    }

    // ================================================================== list items (M3 lists)

    /**
     * One/two/three-line list item: leading icon (24dp), headline (bodyLarge), supporting (bodyMedium),
     * trailing view. Returns the row; supporting TextView is tagged for later updates.
     */
    LinearLayout listItem(int iconRes, String headline, String supporting, View trailing, View.OnClickListener l) {
        LinearLayout r = row();
        r.setMinimumHeight(dp(supporting == null ? 56 : 72));
        r.setPadding(dp(16), dp(10), dp(trailing == null ? 16 : 12), dp(10));
        if (iconRes != 0) {
            ImageView iv = icon(iconRes, 24, t.onSurfaceVariant);
            r.addView(iv);
            r.addView(space(16, 1));
        }
        LinearLayout c = col();
        TextView h = text(headline, M3Theme.BODY_L, t.onSurface);
        c.addView(h);
        TextView s = null;
        if (supporting != null) {
            s = text(supporting, M3Theme.BODY_M, t.onSurfaceVariant);
            s.setPadding(0, dp(2), 0, 0);
            c.addView(s);
        }
        r.addView(c, lpWeight(1));
        if (trailing != null) {
            LinearLayout.LayoutParams tp = new LinearLayout.LayoutParams(-2, -2);
            tp.leftMargin = dp(12);
            r.addView(trailing, tp);
        }
        if (l != null) {
            r.setBackground(ripple(Color.TRANSPARENT, t.onSurface, 0));
            r.setClickable(true);
            r.setFocusable(true);
            r.setOnClickListener(l);
        }
        r.setTag(new TextView[]{h, s});
        return r;
    }

    static TextView supportingOf(View listItem) {
        Object tag = listItem.getTag();
        if (tag instanceof TextView[]) return ((TextView[]) tag)[1];
        return null;
    }

    static TextView headlineOf(View listItem) {
        Object tag = listItem.getTag();
        if (tag instanceof TextView[]) return ((TextView[]) tag)[0];
        return null;
    }

    /** Trailing value text in primary colour (used for settings rows with a current value). */
    TextView trailingValue(String s) {
        TextView tv = text(s, M3Theme.LABEL_L, t.primary);
        tv.setSingleLine(true);
        tv.setEllipsize(TextUtils.TruncateAt.MIDDLE);
        tv.setMaxWidth(dp(150));
        return tv;
    }

    /**
     * Android 16 "expressive" settings group: items inside one rounded container, separated by 2dp gaps
     * with the outer corners 24dp and inner corners 4dp (Pixel Settings look).
     */
    LinearLayout group() {
        return col();
    }

    void addToGroup(LinearLayout group, View item) {
        if (group.getChildCount() > 0) {
            View gap = new View(ctx);
            group.addView(gap, new LinearLayout.LayoutParams(-1, dp(2)));
        }
        group.addView(item, lpMatchWrap());
        restyleGroup(group);
    }

    void restyleGroup(LinearLayout group) {
        java.util.List<View> items = new java.util.ArrayList<>();
        for (int i = 0; i < group.getChildCount(); i++) {
            View v = group.getChildAt(i);
            if (v.getHeight() == dp(2) || (v.getLayoutParams() != null && v.getLayoutParams().height == dp(2))) continue;
            items.add(v);
        }
        for (int i = 0; i < items.size(); i++) {
            float top = i == 0 ? 20 : 4, bot = i == items.size() - 1 ? 20 : 4;
            View v = items.get(i);
            GradientDrawable g = shape(t.surfaceContainerLowest == t.surface ? t.surfaceContainerLow : t.surfaceContainer,
                    top, top, bot, bot);
            if (t.dark) g.setColor(t.surfaceContainer);
            else g.setColor(t.surfaceContainerLowest);
            GradientDrawable mask = shape(Color.WHITE, top, top, bot, bot);
            boolean click = v.isClickable();
            v.setBackground(click ? new RippleDrawable(ColorStateList.valueOf(M3Theme.alpha(t.onSurface, 0.10f)), g, mask) : g);
            v.setClipToOutline(true);
        }
    }

    /** Section header above a group (titleSmall, primary). */
    TextView sectionHeader(String s) {
        TextView tv = text(s, M3Theme.TITLE_S, t.primary);
        tv.setPadding(dp(16), dp(20), dp(16), dp(8));
        return tv;
    }

    /** Pixel-Settings (Android 16) segmented group corners: 24dp outer, 4dp inner. */
    Drawable groupBg(int index, int count, int fill, boolean clickable) {
        float top = index == 0 ? 24 : 4, bot = index == count - 1 ? 24 : 4;
        GradientDrawable g = shape(fill, top, top, bot, bot);
        if (!clickable) return g;
        return new RippleDrawable(ColorStateList.valueOf(M3Theme.alpha(t.onSurface, 0.10f)), g,
                shape(Color.WHITE, top, top, bot, bot));
    }

    /** Lay out a list of rows as one expressive group (2dp gaps). */
    LinearLayout groupOf(java.util.List<View> rows, int fill) {
        LinearLayout g = col();
        int n = rows.size();
        for (int i = 0; i < n; i++) {
            View v = rows.get(i);
            v.setBackground(groupBg(i, n, fill, v.isClickable()));
            LinearLayout.LayoutParams p = lpMatchWrap();
            if (i > 0) p.topMargin = dp(2);
            g.addView(v, p);
        }
        return g;
    }

    /** Assist chip: 32dp, 8dp radius, outline, leading 18dp primary icon. */
    LinearLayout assistChip(String label, int iconRes, View.OnClickListener l) {
        LinearLayout c = row();
        c.setMinimumHeight(dp(32));
        c.setPadding(dp(iconRes != 0 ? 8 : 16), 0, dp(16), 0);
        c.setBackground(ripple(shape(Color.TRANSPARENT, 8, t.outlineVariant, 1), t.onSurface, 8));
        if (iconRes != 0) {
            c.addView(icon(iconRes, 18, t.primary));
            c.addView(space(8, 1));
        }
        TextView tv = text(label, M3Theme.LABEL_L, t.onSurface);
        tv.setSingleLine(true);
        c.addView(tv);
        c.setClickable(true);
        c.setFocusable(true);
        c.setOnClickListener(v -> {
            v.performHapticFeedback(HapticFeedbackConstants.CONTEXT_CLICK);
            if (l != null) l.onClick(v);
        });
        c.setTag(tv);
        return c;
    }

    // ================================================================== text field

    /** Outlined text field (M3): 56dp min height, 4dp→12dp radius (expressive), 2dp primary focus stroke. */
    EditText field(String hint, String initial, boolean mono) {
        EditText et = new EditText(ctx);
        et.setHint(hint);
        et.setText(initial);
        style(et, M3Theme.BODY_L, t.onSurface);
        if (mono) {
            et.setTypeface(M3Theme.mono());
            et.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        }
        et.setHintTextColor(t.onSurfaceVariant);
        et.setMinHeight(dp(56));
        et.setPadding(dp(16), dp(14), dp(16), dp(14));
        StateListDrawable sl = new StateListDrawable();
        sl.addState(new int[]{android.R.attr.state_focused}, shape(Color.TRANSPARENT, 12, t.primary, 2));
        sl.addState(new int[]{}, shape(Color.TRANSPARENT, 12, t.outline, 1));
        et.setBackground(sl);
        et.setHighlightColor(M3Theme.alpha(t.primary, 0.3f));
        if (Build.VERSION.SDK_INT >= 29) {
            GradientDrawable cursor = shape(t.primary, 1);
            cursor.setSize(dp(2), dp(20));
            et.setTextCursorDrawable(cursor);
        }
        if (mono) {
            et.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
                    | InputType.TYPE_TEXT_FLAG_MULTI_LINE | InputType.TYPE_TEXT_VARIATION_URI);
        }
        return et;
    }

    /** Search bar (M3): 56dp, full radius, surfaceContainerHigh, leading search icon. */
    LinearLayout searchBar(String hint, android.text.TextWatcher watcher, EditText[] out) {
        LinearLayout r = row();
        r.setMinimumHeight(dp(56));
        r.setPadding(dp(16), 0, dp(16), 0);
        r.setBackground(shape(t.surfaceContainerHigh, 28));
        r.addView(icon(R.drawable.ms_search, 24, t.onSurfaceVariant));
        EditText et = new EditText(ctx);
        et.setHint(hint);
        style(et, M3Theme.BODY_L, t.onSurface);
        et.setHintTextColor(t.onSurfaceVariant);
        et.setBackground(null);
        et.setSingleLine(true);
        et.setPadding(dp(16), 0, 0, 0);
        if (watcher != null) et.addTextChangedListener(watcher);
        r.addView(et, lpWeight(1));
        if (out != null && out.length > 0) out[0] = et;
        return r;
    }
}
