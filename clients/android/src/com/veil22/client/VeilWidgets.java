package com.veil22.client;

import android.animation.ValueAnimator;
import android.content.Context;
import android.content.res.Configuration;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.RectF;
import android.view.HapticFeedbackConstants;
import android.view.MotionEvent;
import android.view.View;
import android.view.animation.AccelerateDecelerateInterpolator;
import android.view.animation.DecelerateInterpolator;
import android.view.animation.LinearInterpolator;
import android.view.animation.OvershootInterpolator;

/**
 * Minimal Alma-inspired design tokens (auto Light / Dark) and calm power button widget.
 * Tokens match Alma's exact native palette:
 *   Light: bg #F8FAFC, card #FFFFFF, muted #F1F5F9, border #E2E8F0, fg #1A1A1A, primary #7299A0
 *   Dark:  bg #282C34, card #21252B, muted #3B404C, border #3E4451, fg #DCDFE4, primary #61AFEF
 */
final class VeilWidgets {
    private VeilWidgets() {}

    static final int STATE_IDLE = 0;
    static final int STATE_STARTING = 1;
    static final int STATE_CONNECTED = 2;
    static final int STATE_ERROR = 3;

    static final class Palette {
        final boolean dark;
        final int bg;
        final int card;
        final int muted;
        final int secondary;
        final int border;
        final int fg;
        final int fgSub;
        final int fgMuted;
        final int primary;
        final int primaryFg;
        final int primarySoft;
        final int statusOk;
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
                muted = Color.parseColor("#3B404C");
                secondary = Color.parseColor("#3E4451");
                border = Color.parseColor("#3E4451");
                fg = Color.parseColor("#DCDFE4");
                fgSub = Color.parseColor("#B4BAC6");
                fgMuted = Color.parseColor("#8B92A4");
                primary = Color.parseColor("#61AFEF");
                primaryFg = Color.parseColor("#0C111A");
                primarySoft = Color.parseColor("#2461AFEF");
                statusOk = Color.parseColor("#98C379");
                warn = Color.parseColor("#E5C07B");
                warnSoft = Color.parseColor("#24E5C07B");
                danger = Color.parseColor("#E06C75");
                dangerSoft = Color.parseColor("#26B56B6F");
                ripple = Color.parseColor("#24FFFFFF");
            } else {
                bg = Color.parseColor("#F8FAFC");
                card = Color.parseColor("#FFFFFF");
                muted = Color.parseColor("#F1F5F9");
                secondary = Color.parseColor("#E8ECF1");
                border = Color.parseColor("#E2E8F0");
                fg = Color.parseColor("#1A1A1A");
                fgSub = Color.parseColor("#1E293B");
                fgMuted = Color.parseColor("#64748B");
                primary = Color.parseColor("#7299A0");
                primaryFg = Color.parseColor("#F8FAFC");
                primarySoft = Color.parseColor("#1E7299A0");
                statusOk = Color.parseColor("#3D9EA0");
                warn = Color.parseColor("#B8891F");
                warnSoft = Color.parseColor("#22D4A843");
                danger = Color.parseColor("#C45C5C");
                dangerSoft = Color.parseColor("#1AC45C5C");
                ripple = Color.parseColor("#161E293B");
            }
        }

        static Palette of(Context ctx) {
            int mode = ctx.getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK;
            return new Palette(mode == Configuration.UI_MODE_NIGHT_YES);
        }
    }

    /**
     * Quiet, tactile circular power toggle in Alma's minimal aesthetic.
     */
    static final class PowerButtonView extends View {
        private final Palette pal;
        private final float density;
        private final Paint haloPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint discPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint ringPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint spinPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint glyphPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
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
            ringPaint.setStrokeWidth(1.25f * density);

            spinPaint.setStyle(Paint.Style.STROKE);
            spinPaint.setStrokeWidth(2.4f * density);
            spinPaint.setStrokeCap(Paint.Cap.ROUND);
            spinPaint.setColor(pal.warn);

            glyphPaint.setStyle(Paint.Style.STROKE);
            glyphPaint.setStrokeWidth(3.0f * density);
            glyphPaint.setStrokeCap(Paint.Cap.ROUND);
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
                breathAnim.setDuration(2800);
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
                spinAnim.setDuration(1050);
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

        @Override
        protected void onAttachedToWindow() { super.onAttachedToWindow(); syncAnimators(); }

        @Override
        protected void onDetachedFromWindow() { stopAnimators(); super.onDetachedFromWindow(); }

        @Override
        protected void onVisibilityChanged(View changedView, int visibility) {
            super.onVisibilityChanged(changedView, visibility);
            if (visibility == VISIBLE) syncAnimators();
            else stopAnimators();
        }

        @Override
        protected void onDraw(Canvas canvas) {
            float cx = getWidth() * 0.5f;
            float cy = getHeight() * 0.5f;
            float maxR = Math.min(getWidth(), getHeight()) * 0.5f;
            float discR = maxR * 0.72f;
            float ringR = discR + 8f * density;

            if (state == STATE_CONNECTED) {
                int r = Color.red(pal.primary);
                int g = Color.green(pal.primary);
                int b = Color.blue(pal.primary);
                haloPaint.setColor(Color.argb((int) (26 + 18 * breath), r, g, b));
                canvas.drawCircle(cx, cy, discR + (10f + 6f * breath) * density, haloPaint);

                discPaint.setColor(pal.primary);
                canvas.drawCircle(cx, cy, discR, discPaint);
                glyphPaint.setColor(pal.primaryFg);
            } else if (state == STATE_STARTING) {
                discPaint.setColor(pal.card);
                canvas.drawCircle(cx, cy, discR, discPaint);
                ringPaint.setColor(pal.border);
                canvas.drawCircle(cx, cy, discR, ringPaint);

                arcRect.set(cx - ringR, cy - ringR, cx + ringR, cy + ringR);
                canvas.drawArc(arcRect, spinAngle - 90f, 92f, false, spinPaint);
                glyphPaint.setColor(pal.warn);
            } else if (state == STATE_ERROR) {
                discPaint.setColor(pal.card);
                canvas.drawCircle(cx, cy, discR, discPaint);
                ringPaint.setColor(pal.danger);
                canvas.drawCircle(cx, cy, discR, ringPaint);
                glyphPaint.setColor(pal.danger);
            } else {
                discPaint.setColor(pal.card);
                canvas.drawCircle(cx, cy, discR, discPaint);
                ringPaint.setColor(pal.border);
                canvas.drawCircle(cx, cy, discR, ringPaint);
                glyphPaint.setColor(pal.fgSub);
            }

            // Minimal crisp power icon
            float gr = discR * 0.28f;
            glyphRect.set(cx - gr, cy - gr + 1.5f * density, cx + gr, cy + gr + 1.5f * density);
            canvas.drawArc(glyphRect, -52f, 284f, false, glyphPaint);
            canvas.drawLine(cx, cy - gr * 1.15f + 1.5f * density, cx, cy - gr * 0.08f + 1.5f * density, glyphPaint);
        }

        @Override
        public boolean onTouchEvent(MotionEvent event) {
            if (isEnabled()) {
                int act = event.getActionMasked();
                if (act == MotionEvent.ACTION_DOWN) {
                    animate().cancel();
                    animate().scaleX(0.94f).scaleY(0.94f).setDuration(95)
                            .setInterpolator(new DecelerateInterpolator()).start();
                } else if (act == MotionEvent.ACTION_UP || act == MotionEvent.ACTION_CANCEL) {
                    animate().cancel();
                    animate().scaleX(1f).scaleY(1f).setDuration(220)
                            .setInterpolator(new OvershootInterpolator(1.2f)).start();
                    if (act == MotionEvent.ACTION_UP) {
                        performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
                    }
                }
            }
            return super.onTouchEvent(event);
        }

        @Override
        public boolean performClick() { return super.performClick(); }
    }
}
