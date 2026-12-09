package com.veil22.client;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.LinearGradient;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.RectF;
import android.graphics.Shader;
import android.view.View;

/** Lightweight Palette bridge + Canvas charts (zero external chart bloat). */
final class VeilWidgets {
    private VeilWidgets() {}

    static final class Palette {
        final int muted;
        final int fgMuted;
        final int primary;
        final int primaryFg;
        final int danger;

        private Palette(M3Theme t) {
            muted = t.surfaceContainerHighest;
            fgMuted = t.onSurfaceVariant;
            primary = t.primary;
            primaryFg = t.onPrimary;
            danger = t.error;
        }

        static Palette of(M3Theme t) {
            return new Palette(t);
        }
    }

    /** Smooth Bezier area sparkline matching Memory card. */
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
            float usableH = Math.max(1f, h - padTop - 2f);
            float step = (float) w / (values.length - 1);

            linePath.reset();
            float prevX = 0f;
            float prevY = padTop + usableH * (1f - (float) Math.min(1.0, values[0] / peak));
            linePath.moveTo(prevX, prevY);
            for (int i = 1; i < values.length; i++) {
                float x = i * step;
                float y = padTop + usableH * (1f - (float) Math.min(1.0, values[i] / peak));
                linePath.quadTo(prevX, prevY, (prevX + x) * 0.5f, (prevY + y) * 0.5f);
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

    /** 10-bar rounded capsule histogram for Active Connections. */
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
                barPaint.setColor(v > 0 ? Color.argb(i == n - 1 ? 225 : 112, r, g, b) : mutedColor);
                rf.set(x, h - bh, x + barW, h);
                c.drawRoundRect(rf, rad, rad, barPaint);
            }
        }
    }
}
