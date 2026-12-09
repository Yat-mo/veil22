import AppKit
import SwiftUI

// MARK: - Shared Surface Modifier & Compact Chrome Views

extension View {
    func almaSurface(
        fill: Color = AlmaTheme.card,
        radius: CGFloat = 10,
        stroke: Color? = AlmaTheme.border,
        lineWidth: CGFloat = 1
    ) -> some View {
        background(fill)
            .clipShape(RoundedRectangle(cornerRadius: radius, style: .continuous))
            .overlay(
                Group {
                    if let stroke {
                        RoundedRectangle(cornerRadius: radius, style: .continuous)
                            .stroke(stroke, lineWidth: lineWidth)
                    }
                }
            )
    }
}

struct EmblemBadge: View {
    let size: CGFloat
    var bordered: Bool = false

    var body: some View {
        if let ns = cachedEmblemImage {
            Image(nsImage: ns)
                .resizable()
                .interpolation(.high)
                .aspectRatio(contentMode: .fit)
                .frame(width: size, height: size)
                .clipShape(Circle())
                .overlay(Circle().stroke(bordered ? AlmaTheme.border : .clear, lineWidth: 0.8))
        }
    }
}

struct ToastPill: View {
    let text: String
    var compact: Bool = false

    var body: some View {
        Text(text)
            .font(.system(size: compact ? 11 : 12, weight: .medium))
            .foregroundColor(AlmaTheme.primaryFg)
            .padding(.horizontal, compact ? 12 : 14)
            .padding(.vertical, compact ? 5 : 7)
            .background(AlmaTheme.fg.opacity(0.92))
            .clipShape(Capsule())
            .padding(.bottom, compact ? 10 : 16)
            .allowsHitTesting(false)
    }
}

struct ErrorBanner: View {
    let message: String
    var compact: Bool = false

    var body: some View {
        HStack(spacing: compact ? 6 : 8) {
            if !compact {
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(.system(size: 12))
                    .foregroundColor(AlmaTheme.danger)
            }
            Text(message)
                .font(.system(size: compact ? 11 : 12))
                .foregroundColor(AlmaTheme.danger)
                .lineLimit(2)
            Spacer(minLength: 0)
        }
        .padding(.horizontal, compact ? 10 : 12)
        .padding(.vertical, compact ? 6 : 8)
        .almaSurface(
            fill: AlmaTheme.danger.opacity(0.10),
            radius: compact ? 8 : 10,
            stroke: compact ? nil : AlmaTheme.danger.opacity(0.26),
            lineWidth: 0.8
        )
    }
}

struct PhaseDot: View {
    let phase: ConnectionPhase
    var size: CGFloat = 6.5

    var body: some View {
        Circle().fill(phase.dotColor).frame(width: size, height: size)
    }
}

// MARK: - Subtle Press Style

struct QuietPressStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .opacity(configuration.isPressed ? 0.72 : 1.0)
            .scaleEffect(configuration.isPressed ? 0.965 : 1.0)
            .animation(.easeOut(duration: 0.09), value: configuration.isPressed)
    }
}

struct BentoCard<Content: View>: View {
    var watermarkIcon: String? = nil
    var watermarkAngle: Double = -12
    var padding: CGFloat = 14
    var isSelected: Bool = false
    @ViewBuilder let content: Content

    var body: some View {
        ZStack(alignment: .bottomTrailing) {
            if let wm = watermarkIcon {
                Image(systemName: wm)
                    .font(.system(size: 58, weight: .regular))
                    .foregroundColor(AlmaTheme.watermark)
                    .rotationEffect(.degrees(watermarkAngle))
                    .offset(x: 10, y: 12)
                    .allowsHitTesting(false)
            }
            content
                .padding(padding)
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        }
        .almaSurface(
            fill: isSelected ? AlmaTheme.primarySoft : AlmaTheme.card,
            radius: 14,
            stroke: isSelected ? AlmaTheme.primary : AlmaTheme.border,
            lineWidth: isSelected ? 1.25 : 1
        )
    }
}

struct BentoHeader<Trailing: View>: View {
    let icon: String
    let title: String
    var flagPrefix: String = ""
    @ViewBuilder let trailing: Trailing

    init(icon: String, title: String, flagPrefix: String = "", @ViewBuilder trailing: () -> Trailing = { EmptyView() }) {
        self.icon = icon
        self.title = title
        self.flagPrefix = flagPrefix
        self.trailing = trailing()
    }

    var body: some View {
        HStack(spacing: 6) {
            if !flagPrefix.isEmpty {
                Text(flagPrefix).font(.system(size: 13))
            } else {
                Image(systemName: icon)
                    .font(.system(size: 12, weight: .medium))
                    .foregroundColor(AlmaTheme.fgMuted)
            }
            Text(title)
                .font(.system(size: 12, weight: .medium))
                .foregroundColor(AlmaTheme.fgMuted)
                .lineLimit(1)
            Spacer(minLength: 4)
            trailing
        }
    }
}

// MARK: - Bettbox-Style Status Chip

struct StatusChip: View {
    let label: String
    let active: Bool
    var disabled: Bool = false
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 4.5) {
                Circle()
                    .fill(active ? AlmaTheme.primary : Color.clear)
                    .frame(width: 5.5, height: 5.5)
                    .overlay(
                        Circle().stroke(active ? AlmaTheme.primary : AlmaTheme.fgMuted.opacity(0.65), lineWidth: 1.1)
                    )
                Text(label)
                    .font(.system(size: 10.5, weight: active ? .semibold : .medium))
                    .foregroundColor(active ? AlmaTheme.primary : AlmaTheme.fgMuted)
            }
            .padding(.horizontal, 7.5)
            .padding(.vertical, 3)
            .almaSurface(
                fill: active ? AlmaTheme.primarySoft : .clear,
                radius: 7,
                stroke: active ? AlmaTheme.primaryRing : AlmaTheme.border,
                lineWidth: 0.9
            )
        }
        .buttonStyle(QuietPressStyle())
        .disabled(disabled)
        .opacity(disabled ? 0.48 : 1.0)
    }
}

// MARK: - 3-Way Sliding Pill Selector (Rule | Global | Direct)

struct OutboundModeBar: View {
    let currentMode: String
    var compact: Bool = false
    let onSelect: (String) -> Void
    @Namespace private var pillNS

    private let items: [(key: String, title: String, icon: String)] = [
        ("rule", "規則", "list.bullet.rectangle"),
        ("global", "全局", "globe"),
        ("direct", "直連", "arrow.right"),
    ]

    var body: some View {
        HStack(spacing: compact ? 3 : 5) {
            ForEach(items, id: \.key) { item in
                let selected = (currentMode == item.key)
                Button(action: { onSelect(item.key) }) {
                    HStack(spacing: compact ? 4 : 5.5) {
                        Image(systemName: item.icon)
                            .font(.system(size: compact ? 10.5 : 12, weight: selected ? .semibold : .medium))
                        Text(item.title)
                            .font(.system(size: compact ? 11.5 : 12.5, weight: selected ? .semibold : .medium))
                            .lineLimit(1)
                    }
                    .foregroundColor(selected ? AlmaTheme.primary : AlmaTheme.fgMuted)
                    .frame(maxWidth: .infinity)
                    .frame(height: compact ? 28 : 34)
                    .background(
                        ZStack {
                            if selected {
                                Capsule()
                                    .fill(AlmaTheme.primarySoft)
                                    .overlay(Capsule().stroke(AlmaTheme.primaryRing, lineWidth: 1))
                                    .matchedGeometryEffect(id: "modePill", in: pillNS)
                            } else {
                                RoundedRectangle(cornerRadius: compact ? 7 : 9, style: .continuous)
                                    .fill(AlmaTheme.muted.opacity(0.65))
                            }
                        }
                    )
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }
        }
        .animation(.spring(response: 0.26, dampingFraction: 0.82), value: currentMode)
    }
}

// MARK: - Calm Tactile Power Toggle

struct CalmPowerButton: View {
    let phase: ConnectionPhase
    var size: CGFloat = 46
    let action: () -> Void

    private var isConnected: Bool { phase == .running }
    private var isStarting: Bool { phase == .starting }
    private var isFailed: Bool {
        if case .failed = phase { return true }
        return false
    }

    var body: some View {
        Button(action: action) {
            ZStack {
                if isStarting {
                    TimelineView(.periodic(from: .now, by: 1.0 / 30.0)) { tl in
                        let deg = (tl.date.timeIntervalSinceReferenceDate * 320).truncatingRemainder(dividingBy: 360)
                        Circle()
                            .trim(from: 0, to: 0.28)
                            .stroke(AlmaTheme.warn, style: StrokeStyle(lineWidth: 2, lineCap: .round))
                            .frame(width: size + 8, height: size + 8)
                            .rotationEffect(.degrees(deg))
                    }
                } else if isConnected {
                    Circle()
                        .fill(AlmaTheme.primary.opacity(0.16))
                        .frame(width: size + 10, height: size + 10)
                }

                Circle()
                    .fill(isConnected ? AlmaTheme.primary : AlmaTheme.muted)
                    .frame(width: size, height: size)
                    .overlay(
                        Circle().stroke(
                            isConnected ? .clear : (isFailed ? AlmaTheme.danger : AlmaTheme.border),
                            lineWidth: 1
                        )
                    )

                Image(systemName: isConnected ? "pause.fill" : "power")
                    .font(.system(size: size * 0.36, weight: .semibold))
                    .foregroundColor(
                        isConnected ? AlmaTheme.primaryFg
                        : (isStarting ? AlmaTheme.warn : (isFailed ? AlmaTheme.danger : AlmaTheme.fgSub))
                    )
            }
            .frame(width: size + 10, height: size + 10)
            .contentShape(Circle())
        }
        .buttonStyle(QuietPressStyle())
        .help(isConnected ? "斷開連線" : (isStarting ? "取消連線" : "立即連線"))
    }
}

// MARK: - Live Area Sparkline

struct SpeedSparklineView: View {
    let values: [Double]
    var color: Color = AlmaTheme.primary
    var fillOpacity: Double = 0.16
    var minPeak: Double = 1024

    var body: some View {
        GeometryReader { geo in
            let pts = normalizedPoints(width: geo.size.width, height: geo.size.height)
            ZStack {
                if pts.count >= 2 {
                    let line = smoothLinePath(pts)
                    areaPath(from: line, first: pts[0], last: pts[pts.count - 1], height: geo.size.height)
                        .fill(
                            LinearGradient(
                                colors: [color.opacity(fillOpacity), color.opacity(0)],
                                startPoint: .top,
                                endPoint: .bottom
                            )
                        )
                    line.stroke(color, style: StrokeStyle(lineWidth: 1.75, lineCap: .round, lineJoin: .round))
                }
            }
        }
    }

    private func normalizedPoints(width: CGFloat, height: CGFloat) -> [CGPoint] {
        let count = values.count
        guard count >= 2, width > 1, height > 1 else { return [] }
        let maxVal = values.lazy.filter(\.isFinite).max() ?? 0
        let peak = max(maxVal, max(minPeak, 1e-6))
        let padTop: CGFloat = 4
        let usableH = max(1, height - padTop - 2)
        let step = width / CGFloat(count - 1)
        return values.enumerated().map { idx, val in
            let safe = val.isFinite ? val : 0
            let ratio = CGFloat(min(1, max(0, safe / peak)))
            return CGPoint(x: CGFloat(idx) * step, y: padTop + usableH * (1 - ratio))
        }
    }

    private func smoothLinePath(_ pts: [CGPoint]) -> Path {
        var p = Path()
        p.move(to: pts[0])
        for i in 1..<pts.count {
            let prev = pts[i - 1], cur = pts[i]
            p.addQuadCurve(to: CGPoint(x: (prev.x + cur.x) * 0.5, y: (prev.y + cur.y) * 0.5), control: prev)
        }
        p.addLine(to: pts[pts.count - 1])
        return p
    }

    private func areaPath(from line: Path, first: CGPoint, last: CGPoint, height: CGFloat) -> Path {
        var p = line
        p.addLine(to: CGPoint(x: last.x, y: height))
        p.addLine(to: CGPoint(x: first.x, y: height))
        p.closeSubpath()
        return p
    }
}

// MARK: - Traffic Donut Ring

struct DonutChartView: View {
    let upload: Double
    let download: Double
    var lineWidth: CGFloat = 9

    var body: some View {
        let up = max(0, upload.isFinite ? upload : 0)
        let down = max(0, download.isFinite ? download : 0)
        let total = up + down
        let both = up > 0 && down > 0
        let gap: Double = both ? 0.02 : 0
        let upFrac = both ? min(0.92, max(0.08, up / total)) : (up > 0 ? 1 : 0)

        ZStack {
            Circle().stroke(AlmaTheme.muted, lineWidth: lineWidth)
            if total > 0 {
                if down > 0 {
                    Circle()
                        .trim(from: CGFloat(both ? upFrac + gap * 0.5 : 0), to: CGFloat(both ? 1 - gap * 0.5 : 1))
                        .stroke(AlmaTheme.chartAlt, style: StrokeStyle(lineWidth: lineWidth, lineCap: .butt))
                        .rotationEffect(.degrees(-90))
                }
                if up > 0 {
                    Circle()
                        .trim(from: CGFloat(both ? gap * 0.5 : 0), to: CGFloat(both ? upFrac - gap * 0.5 : 1))
                        .stroke(AlmaTheme.primary, style: StrokeStyle(lineWidth: lineWidth, lineCap: .butt))
                        .rotationEffect(.degrees(-90))
                }
            }
        }
        .padding(lineWidth / 2)
        .animation(.easeOut(duration: 0.35), value: total)
    }
}

// MARK: - Active Connections Capsule Histogram

struct CapsuleHistogramView: View {
    let values: [Double]

    var body: some View {
        let peak = max(values.max() ?? 0, 4)
        GeometryReader { geo in
            HStack(alignment: .bottom, spacing: 3.5) {
                ForEach(Array(values.enumerated()), id: \.offset) { idx, v in
                    let frac = CGFloat(min(1, max(0.14, v / peak)))
                    Capsule()
                        .fill(v > 0 ? AlmaTheme.primary.opacity(idx == values.count - 1 ? 0.85 : 0.42) : AlmaTheme.muted)
                        .frame(maxWidth: .infinity)
                        .frame(height: max(4, geo.size.height * frac))
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .bottom)
        }
    }
}

// MARK: - Action Route Badge

struct RouteActionBadge: View {
    let action: String
    var rule: String = ""

    private var color: Color {
        action == "direct" ? AlmaTheme.statusOk : (action == "reject" ? AlmaTheme.danger : AlmaTheme.primary)
    }

    private var label: String {
        action == "direct" ? "直連" : (action == "reject" ? "攔截" : "代理")
    }

    var body: some View {
        HStack(spacing: 4) {
            Text(label)
                .font(.system(size: 10, weight: .semibold))
                .foregroundColor(color)
            if !rule.isEmpty {
                Text(rule)
                    .font(.system(size: 9.5, design: .monospaced))
                    .foregroundColor(color.opacity(0.85))
            }
        }
        .padding(.horizontal, 6.5)
        .padding(.vertical, 2.5)
        .almaSurface(fill: color.opacity(0.12), radius: 5.5, stroke: nil)
    }
}

// MARK: - Menu Bar Icon

func makeMenuBarIcon(phase: ConnectionPhase) -> NSImage {
    let sz = NSSize(width: 18, height: 18)
    let img = NSImage(size: sz, flipped: true) { rect in
        guard let cg = NSGraphicsContext.current?.cgContext else { return false }
        let cx = rect.midX, cy = rect.midY
        let color: NSColor
        switch phase {
        case .stopped:  color = .black
        case .running:  color = NSColor(srgbRed: 61/255, green: 158/255, blue: 160/255, alpha: 1)
        case .starting: color = NSColor(srgbRed: 212/255, green: 168/255, blue: 67/255, alpha: 1)
        case .failed:   color = NSColor(srgbRed: 196/255, green: 92/255, blue: 92/255, alpha: 1)
        }

        cg.setStrokeColor(color.cgColor)
        cg.setLineWidth(1.65)
        cg.setLineCap(.round)
        cg.addArc(center: CGPoint(x: cx, y: cy), radius: 6.8,
                  startAngle: -0.25, endAngle: -.pi * 0.44, clockwise: false)
        cg.strokePath()

        cg.saveGState()
        cg.translateBy(x: cx, y: cy)
        cg.rotate(by: 14 * .pi / 180)
        let r: CGFloat = 5.1, ir = r * 0.27
        let star = CGMutablePath()
        let pts: [(CGFloat, CGFloat)] = [(0,-r),(ir,-ir),(r,0),(ir,ir),(0,r),(-ir,ir),(-r,0),(-ir,-ir)]
        star.move(to: CGPoint(x: pts[0].0, y: pts[0].1))
        for pt in pts.dropFirst() { star.addLine(to: CGPoint(x: pt.0, y: pt.1)) }
        star.closeSubpath()
        cg.setFillColor(color.cgColor)
        cg.addPath(star)
        cg.fillPath()
        cg.restoreGState()
        return true
    }
    img.isTemplate = (phase == .stopped)
    img.accessibilityDescription = "Veil22"
    return img
}
