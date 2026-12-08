import AppKit
import SwiftUI

// MARK: - Subtle Press Style & First-Entry Stagger (honors Reduce Motion)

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
        .background(isSelected ? AlmaTheme.primarySoft : AlmaTheme.card)
        .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .stroke(isSelected ? AlmaTheme.primary : AlmaTheme.border, lineWidth: isSelected ? 1.25 : 1)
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
                Text(flagPrefix)
                    .font(.system(size: 13))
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

// MARK: - Bettbox-Style Status Chip (in Alma palette)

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
            .background(active ? AlmaTheme.primarySoft : Color.clear)
            .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 7, style: .continuous)
                    .stroke(active ? AlmaTheme.primaryRing : AlmaTheme.border, lineWidth: 0.9)
            )
        }
        .buttonStyle(QuietPressStyle())
        .disabled(disabled)
        .opacity(disabled ? 0.48 : 1.0)
    }
}

// MARK: - Bettbox OutboundModeV2 3-Way Sliding Pill Selector (Rule | Global | Direct)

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

// MARK: - Calm Tactile Power Toggle (Alma signature)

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

// MARK: - Live Area Sparkline (Bettbox NetworkSpeed style in Alma primary)

struct SpeedSparklineView: View {
    let values: [Double]
    var color: Color = AlmaTheme.primary
    var fillOpacity: Double = 0.16

    var body: some View {
        GeometryReader { geo in
            let w = geo.size.width
            let h = geo.size.height
            let pts = normalizedPoints(width: w, height: h)
            ZStack {
                if pts.count >= 2 {
                    smoothAreaPath(pts, height: h)
                        .fill(
                            LinearGradient(
                                colors: [color.opacity(fillOpacity), color.opacity(0.0)],
                                startPoint: .top,
                                endPoint: .bottom
                            )
                        )
                    smoothLinePath(pts)
                        .stroke(color, style: StrokeStyle(lineWidth: 1.75, lineCap: .round, lineJoin: .round))
                }
            }
        }
    }

    private func normalizedPoints(width: CGFloat, height: CGFloat) -> [CGPoint] {
        let count = values.count
        guard count >= 2, width > 1, height > 1 else { return [] }
        let peak = max(values.max() ?? 0, 1024)
        let padTop: CGFloat = 4
        let padBot: CGFloat = 2
        let usableH = max(1, height - padTop - padBot)
        let step = width / CGFloat(count - 1)
        return values.enumerated().map { idx, val in
            let ratio = CGFloat(min(1, max(0, val / peak)))
            let y = padTop + usableH * (1 - ratio)
            return CGPoint(x: CGFloat(idx) * step, y: y)
        }
    }

    private func smoothLinePath(_ pts: [CGPoint]) -> Path {
        var p = Path()
        p.move(to: pts[0])
        for i in 1..<pts.count {
            let prev = pts[i - 1]
            let cur = pts[i]
            let mid = CGPoint(x: (prev.x + cur.x) * 0.5, y: (prev.y + cur.y) * 0.5)
            p.addQuadCurve(to: mid, control: prev)
        }
        if let last = pts.last { p.addLine(to: last) }
        return p
    }

    private func smoothAreaPath(_ pts: [CGPoint], height: CGFloat) -> Path {
        var p = smoothLinePath(pts)
        if let last = pts.last, let first = pts.first {
            p.addLine(to: CGPoint(x: last.x, y: height))
            p.addLine(to: CGPoint(x: first.x, y: height))
            p.closeSubpath()
        }
        return p
    }
}

// MARK: - Traffic Donut Ring (Bettbox TrafficUsage style)

struct DonutChartView: View {
    let upload: Double
    let download: Double
    var lineWidth: CGFloat = 9

    var body: some View {
        let total = upload + download
        let upFrac = total > 0 ? min(0.98, max(0.02, upload / total)) : 0
        let downFrac = total > 0 ? max(0, 1 - upFrac) : 0
        let gap: Double = (upload > 0 && download > 0) ? 0.025 : 0

        ZStack {
            Circle()
                .stroke(AlmaTheme.muted, lineWidth: lineWidth)
            if total > 0 {
                if download > 0 {
                    Circle()
                        .trim(from: CGFloat(upFrac + gap), to: CGFloat(max(upFrac + gap, upFrac + downFrac - gap)))
                        .stroke(AlmaTheme.chartAlt, style: StrokeStyle(lineWidth: lineWidth, lineCap: .butt))
                        .rotationEffect(.degrees(-90))
                }
                if upload > 0 {
                    Circle()
                        .trim(from: 0, to: CGFloat(max(0.015, upFrac - gap)))
                        .stroke(AlmaTheme.primary, style: StrokeStyle(lineWidth: lineWidth, lineCap: .butt))
                        .rotationEffect(.degrees(-90))
                }
            }
        }
        .padding(lineWidth / 2)
        .animation(.easeOut(duration: 0.35), value: upload + download)
    }
}

// MARK: - Active Connections Capsule Histogram (Bettbox DashboardCapsules style)

struct CapsuleHistogramView: View {
    let values: [Double]

    var body: some View {
        let peak = max(values.max() ?? 0, 4)
        GeometryReader { geo in
            HStack(alignment: .bottom, spacing: 3.5) {
                ForEach(Array(values.enumerated()), id: \.offset) { idx, v in
                    let frac = CGFloat(min(1, max(0.14, v / peak)))
                    let isLast = idx == values.count - 1
                    Capsule()
                        .fill(v > 0 ? AlmaTheme.primary.opacity(isLast ? 0.85 : 0.42) : AlmaTheme.muted)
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
        switch action {
        case "direct": return AlmaTheme.statusOk
        case "reject": return AlmaTheme.danger
        default:       return AlmaTheme.primary
        }
    }

    private var label: String {
        switch action {
        case "direct": return "直連"
        case "reject": return "攔截"
        default:       return "代理"
        }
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
        .background(color.opacity(0.12))
        .clipShape(RoundedRectangle(cornerRadius: 5.5, style: .continuous))
    }
}

// MARK: - Menu Bar Icon (broken circle + tilted 4-point star motif in Alma palette)

func makeMenuBarIcon(phase: ConnectionPhase) -> NSImage {
    let sz = NSSize(width: 18, height: 18)
    let img = NSImage(size: sz, flipped: true) { rect in
        guard let cg = NSGraphicsContext.current?.cgContext else { return false }
        let cx = rect.midX
        let cy = rect.midY

        let color: NSColor
        switch phase {
        case .stopped:  color = NSColor.black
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
        let r: CGFloat = 5.1
        let ir: CGFloat = r * 0.27
        let star = CGMutablePath()
        star.move(to: CGPoint(x: 0, y: -r))
        star.addLine(to: CGPoint(x: ir, y: -ir))
        star.addLine(to: CGPoint(x: r, y: 0))
        star.addLine(to: CGPoint(x: ir, y: ir))
        star.addLine(to: CGPoint(x: 0, y: r))
        star.addLine(to: CGPoint(x: -ir, y: ir))
        star.addLine(to: CGPoint(x: -r, y: 0))
        star.addLine(to: CGPoint(x: -ir, y: -ir))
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
