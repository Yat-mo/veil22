package com.veil22.client;

import android.animation.ValueAnimator;
import android.content.Context;
import android.graphics.Canvas;
import android.graphics.LinearGradient;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.RectF;
import android.graphics.Shader;
import android.graphics.drawable.Drawable;
import android.view.HapticFeedbackConstants;
import android.view.MotionEvent;
import android.view.View;
import android.view.animation.DecelerateInterpolator;
import android.view.animation.LinearInterpolator;
import android.view.animation.OvershootInterpolator;
import android.view.animation.PathInterpolator;

/** Material 3 Expressive custom views (no AndroidX). */
final class M3Widgets {
    private M3Widgets() {}

    static final int ORB_IDLE = 0, ORB_STARTING = 1, ORB_CONNECTED = 2, ORB_ERROR = 3;

    /** M3 "emphasized" easing. */
    static final PathInterpolator EMPHASIZED = new PathInterpolator(0.2f, 0f, 0f, 1f);
    static final PathInterpolator EMPHASIZED_DECEL = new PathInterpolator(0.05f, 0.7f, 0.1f, 1f);
    private static final LinearInterpolator LINEAR = new LinearInterpolator();
    private static final DecelerateInterpolator DECEL = new DecelerateInterpolator();
    private static final OvershootInterpolator OVERSHOOT = new OvershootInterpolator(2.2f);

    /**
     * Big connect button. Idle = circle; connected = slowly rotating 9-lobe "cookie" (M3 Expressive
     * shape library) with soft pulses; starting = circle with a travelling arc.
     */
    static final class ConnectOrb extends View {
        private final M3Theme t;
        private final float d;
        private final Paint disc = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint pulse = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint arc = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Path shape = new Path();
        private final RectF rf = new RectF();
        private final Drawable glyph;

        private int state = ORB_IDLE;
        private float morph = 0f;          // 0 circle → 1 cookie
        private float rotation = 0f;
        private float pulseT = 0f;
        private float spin = 0f;
        private int fromFill, toFill, fromFg, toFg;
        private float colorT = 1f;
        private ValueAnimator loop, morphAnim;

        ConnectOrb(Context ctx, M3Theme t) {
            super(ctx);
            this.t = t;
            this.d = ctx.getResources().getDisplayMetrics().density;
            glyph = ctx.getDrawable(R.drawable.ms_power_settings_new).mutate();
            arc.setStyle(Paint.Style.STROKE);
            arc.setStrokeCap(Paint.Cap.ROUND);
            arc.setStrokeWidth(4f * d);
            pulse.setStyle(Paint.Style.STROKE);
            pulse.setStrokeWidth(2f * d);
            fromFill = toFill = fill(ORB_IDLE);
            fromFg = toFg = fg(ORB_IDLE);
            setClickable(true);
            setFocusable(true);
            setContentDescription("未連線，點擊連線");
        }

        private int fill(int s) {
            switch (s) {
                case ORB_CONNECTED: return t.primary;
                case ORB_STARTING: return t.secondaryContainer;
                case ORB_ERROR: return t.errorContainer;
                default: return t.primaryContainer;
            }
        }

        private int fg(int s) {
            switch (s) {
                case ORB_CONNECTED: return t.onPrimary;
                case ORB_STARTING: return t.onSecondaryContainer;
                case ORB_ERROR: return t.onErrorContainer;
                default: return t.onPrimaryContainer;
            }
        }

        void setState(int s) {
            if (s == state) return;
            fromFill = currentFill();
            fromFg = currentFg();
            state = s;
            toFill = fill(s);
            toFg = fg(s);
            colorT = 0f;
            setContentDescription(s == ORB_CONNECTED ? "已連線，點擊斷開"
                    : s == ORB_STARTING ? "正在連線，點擊取消" : "未連線，點擊連線");
            if (morphAnim != null) morphAnim.cancel();
            final float startMorph = morph;
            final float target = s == ORB_CONNECTED ? 1f : 0f;
            morphAnim = ValueAnimator.ofFloat(0f, 1f);
            morphAnim.setDuration(550);
            morphAnim.setInterpolator(EMPHASIZED);
            morphAnim.addUpdateListener(a -> {
                float f = (float) a.getAnimatedValue();
                morph = startMorph + (target - startMorph) * f;
                colorT = f;
                invalidate();
            });
            morphAnim.start();
            syncLoop();
        }

        private int currentFill() { return M3Theme.blend(fromFill, toFill, colorT); }
        private int currentFg() { return M3Theme.blend(fromFg, toFg, colorT); }

        private void syncLoop() {
            boolean want = isAttachedToWindow() && getVisibility() == VISIBLE
                    && (state == ORB_CONNECTED || state == ORB_STARTING);
            if (!want) {
                if (loop != null) { loop.cancel(); loop = null; }
                return;
            }
            if (loop != null) return;
            loop = ValueAnimator.ofFloat(0f, 1f);
            loop.setDuration(1000);
            loop.setRepeatCount(ValueAnimator.INFINITE);
            loop.setInterpolator(LINEAR);
            final long[] last = {System.nanoTime()};
            loop.addUpdateListener(a -> {
                long now = System.nanoTime();
                float dt = Math.min(0.05f, (now - last[0]) / 1e9f);
                last[0] = now;
                rotation = (rotation + dt * 14f) % 360f;      // slow cookie rotation
                pulseT = (pulseT + dt / 2.4f) % 1f;          // 2.4 s pulse period
                spin = (spin + dt * 300f) % 360f;            // starting arc
                invalidate();
            });
            loop.start();
        }

        @Override protected void onAttachedToWindow() { super.onAttachedToWindow(); syncLoop(); }
        @Override protected void onDetachedFromWindow() {
            if (loop != null) { loop.cancel(); loop = null; }
            if (morphAnim != null) { morphAnim.cancel(); morphAnim = null; }
            super.onDetachedFromWindow();
        }
        @Override protected void onVisibilityChanged(View v, int vis) { super.onVisibilityChanged(v, vis); syncLoop(); }

        private void buildShape(float cx, float cy, float r) {
            shape.reset();
            final int lobes = 9;
            final float amp = 0.055f * morph;
            final int steps = 96;
            double rot = Math.toRadians(rotation);
            for (int i = 0; i <= steps; i++) {
                double a = (Math.PI * 2 * i) / steps;
                float rr = r * (1f - amp + amp * (float) Math.cos(lobes * (a + rot)));
                float x = cx + rr * (float) Math.cos(a);
                float y = cy + rr * (float) Math.sin(a);
                if (i == 0) shape.moveTo(x, y); else shape.lineTo(x, y);
            }
            shape.close();
        }

        @Override
        protected void onDraw(Canvas c) {
            float cx = getWidth() / 2f, cy = getHeight() / 2f;
            float maxR = Math.min(getWidth(), getHeight()) / 2f;
            float r = maxR * 0.74f;

            if (state == ORB_CONNECTED) {
                for (int k = 0; k < 2; k++) {
                    float p = (pulseT + k * 0.5f) % 1f;
                    float pr = r + (maxR - r) * p;
                    pulse.setColor(M3Theme.alpha(t.primary, 0.35f * (1f - p) * morph));
                    c.drawCircle(cx, cy, pr, pulse);
                }
            }

            disc.setColor(currentFill());
            if (morph <= 0.001f) {
                c.drawCircle(cx, cy, r, disc);
            } else {
                buildShape(cx, cy, r);
                c.drawPath(shape, disc);
            }

            if (state == ORB_STARTING) {
                float ar = r + 7f * d;
                rf.set(cx - ar, cy - ar, cx + ar, cy + ar);
                arc.setColor(t.primary);
                c.drawArc(rf, spin - 90f, 110f, false, arc);
            }

            int gs = Math.round(r * 0.78f);
            glyph.setTint(currentFg());
            glyph.setBounds(Math.round(cx - gs / 2f), Math.round(cy - gs / 2f),
                    Math.round(cx + gs / 2f), Math.round(cy + gs / 2f));
            glyph.draw(c);
        }

        @Override
        public boolean onTouchEvent(MotionEvent e) {
            int act = e.getActionMasked();
            if (act == MotionEvent.ACTION_DOWN) {
                animate().cancel();
                animate().scaleX(0.92f).scaleY(0.92f).setDuration(90).setInterpolator(DECEL).start();
            } else if (act == MotionEvent.ACTION_UP || act == MotionEvent.ACTION_CANCEL) {
                animate().cancel();
                animate().scaleX(1f).scaleY(1f).setDuration(320).setInterpolator(OVERSHOOT).start();
                if (act == MotionEvent.ACTION_UP) performHapticFeedback(HapticFeedbackConstants.CONFIRM);
            }
            return super.onTouchEvent(e);
        }

        @Override public boolean performClick() { return super.performClick(); }
    }

    /** Download (area, primary) + upload (line, tertiary) live chart with soft grid. */
    static final class DualChartView extends View {
        private final Paint rxLine = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint rxFill = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint txLine = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint grid = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Path path = new Path();
        private final Path fillPath = new Path();
        private final float[] rx, tx;
        private final int rxColor;
        private final double minPeak;
        private int lastH = -1;

        DualChartView(Context ctx, M3Theme t, int count, double minPeak) {
            super(ctx);
            float d = ctx.getResources().getDisplayMetrics().density;
            rx = new float[count];
            tx = new float[count];
            this.minPeak = minPeak;
            rxColor = t.primary;
            rxLine.setStyle(Paint.Style.STROKE);
            rxLine.setStrokeWidth(2.2f * d);
            rxLine.setStrokeCap(Paint.Cap.ROUND);
            rxLine.setStrokeJoin(Paint.Join.ROUND);
            rxLine.setColor(t.primary);
            txLine.setStyle(Paint.Style.STROKE);
            txLine.setStrokeWidth(1.6f * d);
            txLine.setStrokeCap(Paint.Cap.ROUND);
            txLine.setStrokeJoin(Paint.Join.ROUND);
            txLine.setColor(t.tertiary);
            grid.setStyle(Paint.Style.STROKE);
            grid.setStrokeWidth(Math.max(1f, d * 0.75f));
            grid.setColor(M3Theme.alpha(t.outlineVariant, 0.7f));
            grid.setPathEffect(new android.graphics.DashPathEffect(new float[]{3 * d, 4 * d}, 0));
        }

        void push(double r, double w) {
            System.arraycopy(rx, 1, rx, 0, rx.length - 1);
            System.arraycopy(tx, 1, tx, 0, tx.length - 1);
            rx[rx.length - 1] = (float) Math.max(0, r);
            tx[tx.length - 1] = (float) Math.max(0, w);
            invalidate();
        }

        private void trace(float[] v, double peak, float w, float h, float top) {
            path.reset();
            float step = w / (v.length - 1);
            float usable = h - top - 2f;
            float px = 0, py = top + usable * (1f - (float) Math.min(1, v[0] / peak));
            path.moveTo(px, py);
            for (int i = 1; i < v.length; i++) {
                float x = i * step;
                float y = top + usable * (1f - (float) Math.min(1, v[i] / peak));
                path.quadTo(px, py, (px + x) / 2f, (py + y) / 2f);
                px = x;
                py = y;
            }
            path.lineTo(px, py);
        }

        @Override
        protected void onDraw(Canvas c) {
            int w = getWidth(), h = getHeight();
            if (w < 4 || h < 4) return;
            if (h != lastH) {
                lastH = h;
                rxFill.setShader(new LinearGradient(0, 0, 0, h,
                        M3Theme.alpha(rxColor, 0.28f), M3Theme.alpha(rxColor, 0f), Shader.TileMode.CLAMP));
            }
            for (int i = 1; i <= 3; i++) {
                float y = h * i / 4f;
                c.drawLine(0, y, w, y, grid);
            }
            double peak = minPeak;
            for (float v : rx) peak = Math.max(peak, v);
            for (float v : tx) peak = Math.max(peak, v);
            peak *= 1.15;
            float top = rxLine.getStrokeWidth() + 2f;
            trace(rx, peak, w, h, top);
            fillPath.set(path);
            fillPath.lineTo(w, h);
            fillPath.lineTo(0, h);
            fillPath.close();
            c.drawPath(fillPath, rxFill);
            c.drawPath(path, rxLine);
            trace(tx, peak, w, h, top);
            c.drawPath(path, txLine);
        }
    }

    /** Thin rounded progress/ratio bar (M3 linear indicator look) with two segments. */
    static final class SplitBar extends View {
        private final Paint a = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint b = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint track = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final RectF rf = new RectF();
        private final float gap;
        private double va, vb;

        SplitBar(Context ctx, int colorA, int colorB, int trackColor) {
            super(ctx);
            a.setColor(colorA);
            b.setColor(colorB);
            track.setColor(trackColor);
            gap = 4f * ctx.getResources().getDisplayMetrics().density;
        }

        void set(double x, double y) {
            if (x == va && y == vb) return;
            va = Math.max(0, x);
            vb = Math.max(0, y);
            invalidate();
        }

        @Override
        protected void onDraw(Canvas c) {
            float w = getWidth(), h = getHeight(), r = h / 2f;
            double tot = va + vb;
            if (tot <= 0) {
                rf.set(0, 0, w, h);
                c.drawRoundRect(rf, r, r, track);
                return;
            }
            float wa = (float) (w * va / tot);
            if (va > 0 && vb > 0) wa = Math.max(h, Math.min(w - h - gap, wa));
            if (va > 0) {
                rf.set(0, 0, vb > 0 ? wa : w, h);
                c.drawRoundRect(rf, r, r, a);
            }
            if (vb > 0) {
                rf.set(va > 0 ? wa + gap : 0, 0, w, h);
                c.drawRoundRect(rf, r, r, b);
            }
        }
    }
}
