package com.veil22.client;

import android.animation.ValueAnimator;
import android.content.Context;
import android.content.res.Configuration;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.LinearGradient;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.RectF;
import android.graphics.Shader;
import android.view.HapticFeedbackConstants;
import android.view.MotionEvent;
import android.view.View;
import android.view.animation.AccelerateDecelerateInterpolator;
import android.view.animation.DecelerateInterpolator;
import android.view.animation.LinearInterpolator;
import android.view.animation.OvershootInterpolator;

/**
 * Alma exact native design tokens + crisp custom Canvas charts & uniform stroke icons
 * for the Bettbox-inspired Bento dashboard on Android (zero external icon/chart bloat).
 */
final class VeilWidgets {
    private VeilWidgets() {}

    static final int STATE_IDLE = 0;
    static final int STATE_STARTING = 1;
    static final int STATE_CONNECTED = 2;
    static final int STATE_ERROR = 3;

    // Uniform stroke icon IDs
    static final int IC_HOME = 1;
    static final int IC_NODES = 2;
    static final int IC_RULES = 3;
    static final int IC_MORE = 4;
    static final int IC_GLOBE = 5;
    static final int IC_ARROW_RIGHT = 6;
    static final int IC_SPEED = 7;
    static final int IC_PIE = 8;
    static final int IC_CONN = 9;
    static final int IC_MEM = 10;
    static final int IC_WIFI = 11;
    static final int IC_EYE = 12;
    static final int IC_EYE_OFF = 13;
    static final int IC_REFRESH = 14;
    static final int IC_BOLT = 15;
    static final int IC_LIST = 16;

    static final class Palette {
        final boolean dark;
        final int bg;
        final int card;
        final int navBg;
        final int muted;
        final int secondary;
        final int border;
        final int borderSoft;
        final int fg;
        final int fgSub;
        final int fgMuted;
        final int primary;
        final int primaryFg;
        final int primarySoft;
        final int primaryRing;
        final int chartAlt;
        final int statusOk;
        final int statusOkSoft;
        final int warn;
        final int warnSoft;
        final int danger;
        final int dangerSoft;
        final int ripple;

        private Palette(boolean dark) {
            this.dark = dark;
            if (dark) {
                bg = Color.parseColor("#282C34");
                card = Color.parseColor("#21252B");
                navBg = Color.parseColor("#F01C2026");
                muted = Color.parseColor("#363C48");
                secondary = Color.parseColor("#3E4451");
                border = Color.parseColor("#3E4451");
                borderSoft = Color.parseColor("#323742");
                fg = Color.parseColor("#DCDFE4");
                fgSub = Color.parseColor("#B4BAC6");
                fgMuted = Color.parseColor("#8B92A4");
                primary = Color.parseColor("#61AFEF");
                primaryFg = Color.parseColor("#0C111A");
                primarySoft = Color.parseColor("#2661AFEF");
                primaryRing = Color.parseColor("#5861AFEF");
                chartAlt = Color.parseColor("#849AB2");
                statusOk = Color.parseColor("#98C379");
                statusOkSoft = Color.parseColor("#2298C379");
                warn = Color.parseColor("#E5C07B");
                warnSoft = Color.parseColor("#24E5C07B");
                danger = Color.parseColor("#E06C75");
                dangerSoft = Color.parseColor("#26E06C75");
                ripple = Color.parseColor("#24FFFFFF");
            } else {
                bg = Color.parseColor("#F8FAFC");
                card = Color.parseColor("#FFFFFF");
                navBg = Color.parseColor("#F5FFFFFF");
                muted = Color.parseColor("#F1F5F9");
                secondary = Color.parseColor("#CBD5E1");
                border = Color.parseColor("#E2E8F0");
                borderSoft = Color.parseColor("#EDF2F7");
                fg = Color.parseColor("#1A1A1A");
                fgSub = Color.parseColor("#1E293B");
                fgMuted = Color.parseColor("#64748B");
                primary = Color.parseColor("#7299A0");
                primaryFg = Color.parseColor("#F8FAFC");
                primarySoft = Color.parseColor("#207299A0");
                primaryRing = Color.parseColor("#557299A0");
                chartAlt = Color.parseColor("#A8C2C7");
                statusOk = Color.parseColor("#3D9EA0");
                statusOkSoft = Color.parseColor("#1D3D9EA0");
                warn = Color.parseColor("#B8891F");
                warnSoft = Color.parseColor("#22D4A843");
                danger = Color.parseColor("#C45C5C");
                dangerSoft = Color.parseColor("#1AC45C5C");
                ripple = Color.parseColor("#161E293B");
            }
        }

        /** Bridge: express the Material 3 scheme through the legacy palette so dialogs/widgets follow it. */
        private Palette(M3Theme t) {
            dark = t.dark;
            bg = t.surface;
            card = t.surfaceContainer;
            navBg = t.surfaceContainer;
            muted = t.surfaceContainerHighest;
            secondary = t.outlineVariant;
            border = t.outlineVariant;
            borderSoft = t.outlineVariant;
            fg = t.onSurface;
            fgSub = t.onSurface;
            fgMuted = t.onSurfaceVariant;
            primary = t.primary;
            primaryFg = t.onPrimary;
            primarySoft = t.primaryContainer;
            primaryRing = t.primary;
            chartAlt = t.tertiary;
            statusOk = t.success;
            statusOkSoft = t.successContainer;
            warn = t.warn;
            warnSoft = t.warnContainer;
            danger = t.error;
            dangerSoft = t.errorContainer;
            ripple = M3Theme.alpha(t.onSurface, 0.12f);
        }

        static Palette of(M3Theme t) {
            return new Palette(t);
        }

        static Palette of(Context ctx, String themeMode) {
            if ("dark".equals(themeMode)) return new Palette(true);
            if ("light".equals(themeMode)) return new Palette(false);
            int mode = ctx.getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK;
            return new Palette(mode == Configuration.UI_MODE_NIGHT_YES);
        }
    }

    /** Crisp custom vector stroke icon (uniform weight, round caps, optical alignment). */
    static final class StrokeIconView extends View {
        private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint fillPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Path path = new Path();
        private final RectF rf = new RectF();
        private int icon;
        private int color;
        private float strokeScale = 1.0f;

        StrokeIconView(Context ctx, int icon, int color) {
            super(ctx);
            this.icon = icon;
            this.color = color;
            paint.setStyle(Paint.Style.STROKE);
            paint.setStrokeCap(Paint.Cap.ROUND);
            paint.setStrokeJoin(Paint.Join.ROUND);
            fillPaint.setStyle(Paint.Style.FILL);
        }

        void setIcon(int icon) {
            if (this.icon != icon) {
                this.icon = icon;
                invalidate();
            }
        }

        void setColor(int color) {
            if (this.color != color) {
                this.color = color;
                invalidate();
            }
        }

        void setStrokeScale(float s) {
            this.strokeScale = s;
            invalidate();
        }

        @Override
        protected void onDraw(Canvas c) {
            float w = getWidth();
            float h = getHeight();
            float s = Math.min(w, h);
            if (s <= 0) return;
            float ox = (w - s) * 0.5f;
            float oy = (h - s) * 0.5f;
            paint.setColor(color);
            fillPaint.setColor(color);
            paint.setStrokeWidth(Math.max(1.2f, s * 0.095f * strokeScale));
            path.reset();

            switch (icon) {
                case IC_HOME:
                    path.moveTo(ox + s * 0.16f, oy + s * 0.48f);
                    path.lineTo(ox + s * 0.50f, oy + s * 0.18f);
                    path.lineTo(ox + s * 0.84f, oy + s * 0.48f);
                    c.drawPath(path, paint);
                    path.reset();
                    path.moveTo(ox + s * 0.25f, oy + s * 0.44f);
                    path.lineTo(ox + s * 0.25f, oy + s * 0.80f);
                    path.lineTo(ox + s * 0.75f, oy + s * 0.80f);
                    path.lineTo(ox + s * 0.75f, oy + s * 0.44f);
                    c.drawPath(path, paint);
                    break;

                case IC_NODES: // Compass
                    c.drawCircle(ox + s * 0.5f, oy + s * 0.5f, s * 0.34f, paint);
                    path.moveTo(ox + s * 0.62f, oy + s * 0.38f);
                    path.lineTo(ox + s * 0.54f, oy + s * 0.54f);
                    path.lineTo(ox + s * 0.38f, oy + s * 0.62f);
                    path.lineTo(ox + s * 0.46f, oy + s * 0.46f);
                    path.close();
                    c.drawPath(path, paint);
                    break;

                case IC_RULES: // Split branch
                    c.drawCircle(ox + s * 0.28f, oy + s * 0.26f, s * 0.07f, paint);
                    c.drawCircle(ox + s * 0.28f, oy + s * 0.74f, s * 0.07f, paint);
                    c.drawCircle(ox + s * 0.72f, oy + s * 0.30f, s * 0.07f, paint);
                    c.drawLine(ox + s * 0.28f, oy + s * 0.34f, ox + s * 0.28f, oy + s * 0.66f, paint);
                    path.moveTo(ox + s * 0.28f, oy + s * 0.62f);
                    path.quadTo(ox + s * 0.28f, oy + s * 0.48f, ox + s * 0.72f, oy + s * 0.48f);
                    path.lineTo(ox + s * 0.72f, oy + s * 0.38f);
                    c.drawPath(path, paint);
                    break;

                case IC_MORE: // 2x2 rounded grid
                    float g = s * 0.23f;
                    float r = s * 0.06f;
                    rf.set(ox + s * 0.20f, oy + s * 0.20f, ox + s * 0.20f + g, oy + s * 0.20f + g);
                    c.drawRoundRect(rf, r, r, paint);
                    rf.set(ox + s * 0.57f, oy + s * 0.20f, ox + s * 0.57f + g, oy + s * 0.20f + g);
                    c.drawRoundRect(rf, r, r, paint);
                    rf.set(ox + s * 0.20f, oy + s * 0.57f, ox + s * 0.20f + g, oy + s * 0.57f + g);
                    c.drawRoundRect(rf, r, r, paint);
                    rf.set(ox + s * 0.57f, oy + s * 0.57f, ox + s * 0.57f + g, oy + s * 0.57f + g);
                    c.drawRoundRect(rf, r, r, paint);
                    break;

                case IC_LIST:
                    rf.set(ox + s * 0.17f, oy + s * 0.21f, ox + s * 0.83f, oy + s * 0.79f);
                    c.drawRoundRect(rf, s * 0.10f, s * 0.10f, paint);
                    c.drawLine(ox + s * 0.32f, oy + s * 0.40f, ox + s * 0.68f, oy + s * 0.40f, paint);
                    c.drawLine(ox + s * 0.32f, oy + s * 0.59f, ox + s * 0.60f, oy + s * 0.59f, paint);
                    break;

                case IC_GLOBE:
                    c.drawCircle(ox + s * 0.5f, oy + s * 0.5f, s * 0.34f, paint);
                    rf.set(ox + s * 0.34f, oy + s * 0.16f, ox + s * 0.66f, oy + s * 0.84f);
                    c.drawOval(rf, paint);
                    c.drawLine(ox + s * 0.17f, oy + s * 0.5f, ox + s * 0.83f, oy + s * 0.5f, paint);
                    break;

                case IC_ARROW_RIGHT:
                    c.drawLine(ox + s * 0.20f, oy + s * 0.50f, ox + s * 0.78f, oy + s * 0.50f, paint);
                    path.moveTo(ox + s * 0.56f, oy + s * 0.28f);
                    path.lineTo(ox + s * 0.78f, oy + s * 0.50f);
                    path.lineTo(ox + s * 0.56f, oy + s * 0.72f);
                    c.drawPath(path, paint);
                    break;

                case IC_SPEED:
                    rf.set(ox + s * 0.16f, oy + s * 0.20f, ox + s * 0.84f, oy + s * 0.88f);
                    c.drawArc(rf, 195f, 150f, false, paint);
                    c.drawLine(ox + s * 0.50f, oy + s * 0.64f, ox + s * 0.68f, oy + s * 0.42f, paint);
                    c.drawCircle(ox + s * 0.50f, oy + s * 0.64f, s * 0.055f, fillPaint);
                    break;

                case IC_PIE:
                    rf.set(ox + s * 0.17f, oy + s * 0.17f, ox + s * 0.83f, oy + s * 0.83f);
                    c.drawArc(rf, -90f, 250f, false, paint);
                    c.drawArc(rf, 185f, 65f, false, paint);
                    break;

                case IC_CONN:
                    c.drawLine(ox + s * 0.22f, oy + s * 0.70f, ox + s * 0.22f, oy + s * 0.44f, paint);
                    c.drawLine(ox + s * 0.50f, oy + s * 0.70f, ox + s * 0.50f, oy + s * 0.24f, paint);
                    c.drawLine(ox + s * 0.78f, oy + s * 0.70f, ox + s * 0.78f, oy + s * 0.36f, paint);
                    break;

                case IC_MEM:
                    rf.set(ox + s * 0.24f, oy + s * 0.24f, ox + s * 0.76f, oy + s * 0.76f);
                    c.drawRoundRect(rf, s * 0.08f, s * 0.08f, paint);
                    rf.set(ox + s * 0.39f, oy + s * 0.39f, ox + s * 0.61f, oy + s * 0.61f);
                    c.drawRect(rf, paint);
                    c.drawLine(ox + s * 0.38f, oy + s * 0.14f, ox + s * 0.38f, oy + s * 0.24f, paint);
                    c.drawLine(ox + s * 0.62f, oy + s * 0.14f, ox + s * 0.62f, oy + s * 0.24f, paint);
                    c.drawLine(ox + s * 0.38f, oy + s * 0.76f, ox + s * 0.38f, oy + s * 0.86f, paint);
                    c.drawLine(ox + s * 0.62f, oy + s * 0.76f, ox + s * 0.62f, oy + s * 0.86f, paint);
                    break;

                case IC_WIFI:
                    rf.set(ox + s * 0.14f, oy + s * 0.24f, ox + s * 0.86f, oy + s * 0.96f);
                    c.drawArc(rf, 225f, 90f, false, paint);
                    rf.set(ox + s * 0.29f, oy + s * 0.40f, ox + s * 0.71f, oy + s * 0.82f);
                    c.drawArc(rf, 225f, 90f, false, paint);
                    c.drawCircle(ox + s * 0.50f, oy + s * 0.72f, s * 0.06f, fillPaint);
                    break;

                case IC_EYE:
                case IC_EYE_OFF:
                    path.moveTo(ox + s * 0.14f, oy + s * 0.50f);
                    path.quadTo(ox + s * 0.50f, oy + s * 0.20f, ox + s * 0.86f, oy + s * 0.50f);
                    path.quadTo(ox + s * 0.50f, oy + s * 0.80f, ox + s * 0.14f, oy + s * 0.50f);
                    c.drawPath(path, paint);
                    c.drawCircle(ox + s * 0.50f, oy + s * 0.50f, s * 0.10f, paint);
                    if (icon == IC_EYE_OFF) {
                        c.drawLine(ox + s * 0.20f, oy + s * 0.80f, ox + s * 0.80f, oy + s * 0.20f, paint);
                    }
                    break;

                case IC_REFRESH:
                    rf.set(ox + s * 0.20f, oy + s * 0.20f, ox + s * 0.80f, oy + s * 0.80f);
                    c.drawArc(rf, -60f, 290f, false, paint);
                    path.moveTo(ox + s * 0.64f, oy + s * 0.16f);
                    path.lineTo(ox + s * 0.78f, oy + s * 0.28f);
                    path.lineTo(ox + s * 0.62f, oy + s * 0.34f);
                    c.drawPath(path, paint);
                    break;

                case IC_BOLT:
                    path.moveTo(ox + s * 0.56f, oy + s * 0.14f);
                    path.lineTo(ox + s * 0.26f, oy + s * 0.54f);
                    path.lineTo(ox + s * 0.50f, oy + s * 0.54f);
                    path.lineTo(ox + s * 0.44f, oy + s * 0.86f);
                    path.lineTo(ox + s * 0.74f, oy + s * 0.46f);
                    path.lineTo(ox + s * 0.50f, oy + s * 0.46f);
                    path.close();
                    c.drawPath(path, paint);
                    break;
            }
        }
    }

    /** Tactile circular power toggle in Alma's minimal aesthetic. */
    static final class PowerButtonView extends View {
        private final Palette pal;
        private final float density;
        private final Paint haloPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint discPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint ringPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint spinPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint glyphPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint barPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final RectF arcRect = new RectF();
        private final RectF glyphRect = new RectF();

        private int state = STATE_IDLE;
        private float breath = 0f;
        private float spinAngle = 0f;
        private ValueAnimator breathAnim;
        private ValueAnimator spinAnim;

        PowerButtonView(Context ctx, Palette pal) {
            super(ctx);
            this.pal = pal;
            this.density = ctx.getResources().getDisplayMetrics().density;
            setClickable(true);
            setFocusable(true);
            setContentDescription("連線開關");

            ringPaint.setStyle(Paint.Style.STROKE);
            ringPaint.setStrokeWidth(1.2f * density);

            spinPaint.setStyle(Paint.Style.STROKE);
            spinPaint.setStrokeWidth(2.2f * density);
            spinPaint.setStrokeCap(Paint.Cap.ROUND);
            spinPaint.setColor(pal.warn);

            glyphPaint.setStyle(Paint.Style.STROKE);
            glyphPaint.setStrokeWidth(2.4f * density);
            glyphPaint.setStrokeCap(Paint.Cap.ROUND);

            barPaint.setStyle(Paint.Style.FILL);
        }

        void setState(int newState) {
            if (state == newState) return;
            state = newState;
            if (state == STATE_CONNECTED) setContentDescription("已連線，點擊斷開");
            else if (state == STATE_STARTING) setContentDescription("正在連線，點擊取消");
            else setContentDescription("未連線，點擊連線");
            syncAnimators();
            invalidate();
        }

        private void syncAnimators() {
            stopAnimators();
            if (!isAttachedToWindow() || getVisibility() != VISIBLE) return;
            if (state == STATE_CONNECTED) {
                breathAnim = ValueAnimator.ofFloat(0f, 1f);
                breathAnim.setDuration(2600);
                breathAnim.setRepeatMode(ValueAnimator.REVERSE);
                breathAnim.setRepeatCount(ValueAnimator.INFINITE);
                breathAnim.setInterpolator(new AccelerateDecelerateInterpolator());
                breathAnim.addUpdateListener(a -> {
                    breath = (float) a.getAnimatedValue();
                    invalidate();
                });
                breathAnim.start();
            } else if (state == STATE_STARTING) {
                spinAnim = ValueAnimator.ofFloat(0f, 360f);
                spinAnim.setDuration(1000);
                spinAnim.setRepeatCount(ValueAnimator.INFINITE);
                spinAnim.setInterpolator(new LinearInterpolator());
                spinAnim.addUpdateListener(a -> {
                    spinAngle = (float) a.getAnimatedValue();
                    invalidate();
                });
                spinAnim.start();
            }
        }

        private void stopAnimators() {
            if (breathAnim != null) { breathAnim.cancel(); breathAnim = null; }
            if (spinAnim != null) { spinAnim.cancel(); spinAnim = null; }
        }

        @Override protected void onAttachedToWindow() { super.onAttachedToWindow(); syncAnimators(); }
        @Override protected void onDetachedFromWindow() { stopAnimators(); super.onDetachedFromWindow(); }
        @Override protected void onVisibilityChanged(View v, int vis) {
            super.onVisibilityChanged(v, vis);
            if (vis == VISIBLE) syncAnimators(); else stopAnimators();
        }

        @Override
        protected void onDraw(Canvas canvas) {
            float cx = getWidth() * 0.5f;
            float cy = getHeight() * 0.5f;
            float maxR = Math.min(getWidth(), getHeight()) * 0.5f;
            float discR = maxR * 0.77f;
            float ringR = discR + 4.5f * density;

            if (state == STATE_CONNECTED) {
                int r = Color.red(pal.primary), g = Color.green(pal.primary), b = Color.blue(pal.primary);
                haloPaint.setColor(Color.argb((int) (26 + 20 * breath), r, g, b));
                canvas.drawCircle(cx, cy, discR + (4.5f + 3.5f * breath) * density, haloPaint);
                discPaint.setColor(pal.primary);
                canvas.drawCircle(cx, cy, discR, discPaint);

                // Clean pause bars (matching Bettbox active stop cue)
                barPaint.setColor(pal.primaryFg);
                float bw = discR * 0.21f;
                float bh = discR * 0.62f;
                float gap = discR * 0.14f;
                float cr = bw * 0.45f;
                glyphRect.set(cx - gap - bw, cy - bh * 0.5f, cx - gap, cy + bh * 0.5f);
                canvas.drawRoundRect(glyphRect, cr, cr, barPaint);
                glyphRect.set(cx + gap, cy - bh * 0.5f, cx + gap + bw, cy + bh * 0.5f);
                canvas.drawRoundRect(glyphRect, cr, cr, barPaint);
                return;
            }

            if (state == STATE_STARTING) {
                discPaint.setColor(pal.muted);
                canvas.drawCircle(cx, cy, discR, discPaint);
                ringPaint.setColor(pal.border);
                canvas.drawCircle(cx, cy, discR, ringPaint);
                arcRect.set(cx - ringR, cy - ringR, cx + ringR, cy + ringR);
                canvas.drawArc(arcRect, spinAngle - 90f, 96f, false, spinPaint);
                glyphPaint.setColor(pal.warn);
            } else if (state == STATE_ERROR) {
                discPaint.setColor(pal.dangerSoft);
                canvas.drawCircle(cx, cy, discR, discPaint);
                ringPaint.setColor(pal.danger);
                canvas.drawCircle(cx, cy, discR, ringPaint);
                glyphPaint.setColor(pal.danger);
            } else {
                discPaint.setColor(pal.muted);
                canvas.drawCircle(cx, cy, discR, discPaint);
                ringPaint.setColor(pal.border);
                canvas.drawCircle(cx, cy, discR, ringPaint);
                glyphPaint.setColor(pal.fgSub);
            }

            float gr = discR * 0.34f;
            glyphPaint.setStrokeWidth(Math.max(1.8f * density, discR * 0.105f));
            glyphRect.set(cx - gr, cy - gr + 1f * density, cx + gr, cy + gr + 1f * density);
            canvas.drawArc(glyphRect, -52f, 284f, false, glyphPaint);
            canvas.drawLine(cx, cy - gr * 1.15f + 1f * density, cx, cy - gr * 0.05f + 1f * density, glyphPaint);
        }

        @Override
        public boolean onTouchEvent(MotionEvent event) {
            if (isEnabled()) {
                int act = event.getActionMasked();
                if (act == MotionEvent.ACTION_DOWN) {
                    animate().cancel();
                    animate().scaleX(0.93f).scaleY(0.93f).setDuration(85)
                            .setInterpolator(new DecelerateInterpolator()).start();
                } else if (act == MotionEvent.ACTION_UP || act == MotionEvent.ACTION_CANCEL) {
                    animate().cancel();
                    animate().scaleX(1f).scaleY(1f).setDuration(210)
                            .setInterpolator(new OvershootInterpolator(1.25f)).start();
                    if (act == MotionEvent.ACTION_UP) {
                        performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
                    }
                }
            }
            return super.onTouchEvent(event);
        }

        @Override public boolean performClick() { return super.performClick(); }
    }

    /** Smooth Bezier area sparkline matching Bettbox NetworkSpeed / Memory cards. */
    static final class SpeedChartView extends View {
        private final Paint linePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint fillPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Path linePath = new Path();
        private final Path fillPath = new Path();
        private final int lineColor;
        private final double minPeak;
        private final float[] values;
        private int lastH = -1;

        SpeedChartView(Context ctx, int color, int count, double minPeak) {
            super(ctx);
            this.lineColor = color;
            this.minPeak = minPeak;
            this.values = new float[count];
            float d = ctx.getResources().getDisplayMetrics().density;
            linePaint.setStyle(Paint.Style.STROKE);
            linePaint.setStrokeWidth(1.8f * d);
            linePaint.setStrokeCap(Paint.Cap.ROUND);
            linePaint.setStrokeJoin(Paint.Join.ROUND);
            linePaint.setColor(color);
            fillPaint.setStyle(Paint.Style.FILL);
        }

        void push(double v) {
            System.arraycopy(values, 1, values, 0, values.length - 1);
            values[values.length - 1] = (float) Math.max(0, v);
            invalidate();
        }

        void clear() {
            for (int i = 0; i < values.length; i++) values[i] = 0f;
            invalidate();
        }

        @Override
        protected void onDraw(Canvas c) {
            int w = getWidth(), h = getHeight();
            if (w <= 2 || h <= 2) return;
            if (h != lastH) {
                lastH = h;
                int top = Color.argb(48, Color.red(lineColor), Color.green(lineColor), Color.blue(lineColor));
                int bot = Color.argb(0, Color.red(lineColor), Color.green(lineColor), Color.blue(lineColor));
                fillPaint.setShader(new LinearGradient(0, 0, 0, h, top, bot, Shader.TileMode.CLAMP));
            }
            double peak = minPeak;
            for (float v : values) if (v > peak) peak = v;

            float padTop = linePaint.getStrokeWidth() + 2f;
            float padBot = 2f;
            float usableH = Math.max(1f, h - padTop - padBot);
            float step = (float) w / (values.length - 1);

            linePath.reset();
            float prevX = 0f;
            float prevY = padTop + usableH * (1f - (float) Math.min(1.0, values[0] / peak));
            linePath.moveTo(prevX, prevY);
            for (int i = 1; i < values.length; i++) {
                float x = i * step;
                float y = padTop + usableH * (1f - (float) Math.min(1.0, values[i] / peak));
                float mx = (prevX + x) * 0.5f;
                float my = (prevY + y) * 0.5f;
                linePath.quadTo(prevX, prevY, mx, my);
                prevX = x;
                prevY = y;
            }
            linePath.lineTo(prevX, prevY);

            fillPath.set(linePath);
            fillPath.lineTo(w, h);
            fillPath.lineTo(0, h);
            fillPath.close();

            c.drawPath(fillPath, fillPaint);
            c.drawPath(linePath, linePaint);
        }
    }

    /** Crisp split Donut chart for Upload / Download traffic usage. */
    static final class DonutChartView extends View {
        private final Paint trackPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint upPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint downPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final RectF rf = new RectF();
        private final float strokePx;
        private double upBytes = 0;
        private double downBytes = 0;

        DonutChartView(Context ctx, Palette pal, float strokeDp) {
            super(ctx);
            this.strokePx = strokeDp * ctx.getResources().getDisplayMetrics().density;
            trackPaint.setStyle(Paint.Style.STROKE);
            trackPaint.setStrokeWidth(strokePx);
            trackPaint.setColor(pal.muted);

            upPaint.setStyle(Paint.Style.STROKE);
            upPaint.setStrokeWidth(strokePx);
            upPaint.setColor(pal.primary);

            downPaint.setStyle(Paint.Style.STROKE);
            downPaint.setStrokeWidth(strokePx);
            downPaint.setColor(pal.chartAlt);
        }

        void setData(double up, double down) {
            if (upBytes == up && downBytes == down) return;
            upBytes = Math.max(0, up);
            downBytes = Math.max(0, down);
            invalidate();
        }

        @Override
        protected void onDraw(Canvas c) {
            float s = Math.min(getWidth(), getHeight());
            if (s <= strokePx) return;
            float ox = (getWidth() - s) * 0.5f + strokePx * 0.5f;
            float oy = (getHeight() - s) * 0.5f + strokePx * 0.5f;
            float d = s - strokePx;
            rf.set(ox, oy, ox + d, oy + d);

            c.drawArc(rf, 0f, 360f, false, trackPaint);
            double total = upBytes + downBytes;
            if (total <= 0) return;

            boolean both = upBytes > 0 && downBytes > 0;
            float gap = both ? 5f : 0f;
            float upSweep = (float) (360.0 * (upBytes / total));
            if (both) upSweep = Math.max(12f, Math.min(348f, upSweep));
            float downSweep = 360f - upSweep;

            if (upBytes > 0 && upSweep > gap) {
                c.drawArc(rf, -90f, upSweep - gap, false, upPaint);
            }
            if (downBytes > 0 && downSweep > gap) {
                c.drawArc(rf, -90f + upSweep, downSweep - gap, false, downPaint);
            }
        }
    }

    /** 10-bar rounded capsule histogram for Active Connections (Bettbox DashboardCapsules). */
    static final class CapsuleBarView extends View {
        private final Paint barPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final RectF rf = new RectF();
        private final int activeColor;
        private final int mutedColor;
        private final float[] values;
        private final float gapPx;

        CapsuleBarView(Context ctx, Palette pal, int count) {
            super(ctx);
            this.activeColor = pal.primary;
            this.mutedColor = pal.muted;
            this.values = new float[count];
            this.gapPx = 3.5f * ctx.getResources().getDisplayMetrics().density;
            barPaint.setStyle(Paint.Style.FILL);
        }

        void push(double v) {
            System.arraycopy(values, 1, values, 0, values.length - 1);
            values[values.length - 1] = (float) Math.max(0, v);
            invalidate();
        }

        void clear() {
            for (int i = 0; i < values.length; i++) values[i] = 0f;
            invalidate();
        }

        @Override
        protected void onDraw(Canvas c) {
            int w = getWidth(), h = getHeight();
            if (w <= 0 || h <= 0) return;
            float peak = 4f;
            for (float v : values) if (v > peak) peak = v;
            int n = values.length;
            float barW = Math.max(2f, (w - gapPx * (n - 1)) / n);
            float rad = barW * 0.5f;
            int r = Color.red(activeColor), g = Color.green(activeColor), b = Color.blue(activeColor);
            for (int i = 0; i < n; i++) {
                float v = values[i];
                float frac = Math.max(0.16f, Math.min(1f, v / peak));
                float bh = Math.max(barW, h * frac);
                float x = i * (barW + gapPx);
                if (v > 0) {
                    barPaint.setColor(Color.argb(i == n - 1 ? 225 : 112, r, g, b));
                } else {
                    barPaint.setColor(mutedColor);
                }
                rf.set(x, h - bh, x + barW, h);
                c.drawRoundRect(rf, rad, rad, barPaint);
            }
        }
    }
}
