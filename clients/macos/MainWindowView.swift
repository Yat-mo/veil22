import AppKit
import SwiftUI

// MARK: - Main Desktop Window (Alma Slim Rail × Bettbox Bento Workspace)

struct MainWindowView: View {
    @ObservedObject var ctl: VeilController
    @Namespace private var railNS
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        ZStack(alignment: .bottom) {
            HStack(spacing: 0) {
                sidebarRail
                Rectangle()
                    .fill(AlmaTheme.border)
                    .frame(width: 1)
                pageHost
            }
            .background(AlmaTheme.bg)

            if let t = ctl.toast {
                Text(t)
                    .font(.system(size: 12, weight: .medium))
                    .foregroundColor(AlmaTheme.primaryFg)
                    .padding(.horizontal, 14)
                    .padding(.vertical, 7)
                    .background(AlmaTheme.fg.opacity(0.92))
                    .clipShape(Capsule())
                    .padding(.bottom, 16)
                    .transition(.move(edge: .bottom).combined(with: .opacity))
                    .allowsHitTesting(false)
            }

            if ctl.showImport {
                importModalOverlay
            }
        }
        .frame(minWidth: 680, minHeight: 490)
        .onAppear {
            ctl.syncTextBuffersFromSettings()
            if !ctl.hasAnimatedEntry {
                if reduceMotion {
                    ctl.hasAnimatedEntry = true
                } else {
                    withAnimation(.easeOut(duration: 0.34)) {
                        ctl.hasAnimatedEntry = true
                    }
                }
            }
        }
    }

    // MARK: - Left Slim Icon Rail

    private var sidebarRail: some View {
        VStack(spacing: 6) {
            if let ns = cachedEmblemImage {
                Image(nsImage: ns)
                    .resizable()
                    .interpolation(.high)
                    .aspectRatio(contentMode: .fit)
                    .frame(width: 28, height: 28)
                    .clipShape(Circle())
                    .overlay(Circle().stroke(AlmaTheme.border, lineWidth: 0.8))
                    .padding(.bottom, 10)
            }

            ForEach([NavTab.dashboard, .proxies, .rules, .connections, .logs]) { tab in
                railItem(tab)
            }

            Spacer()

            // Compact live connection dot at bottom of rail
            Circle()
                .fill(phaseDotColor)
                .frame(width: 7, height: 7)
                .help(phaseStatusText)
                .padding(.bottom, 6)

            railItem(.settings)
        }
        .padding(.top, 38) // clear macOS traffic lights cleanly
        .padding(.bottom, 14)
        .frame(width: 60)
        .frame(maxHeight: .infinity)
        .background(AlmaTheme.rail)
    }

    private func railItem(_ tab: NavTab) -> some View {
        let active = (ctl.activeTab == tab)
        return Button(action: {
            withAnimation(.spring(response: 0.24, dampingFraction: 0.85)) {
                ctl.activeTab = tab
            }
            if tab == .connections {
                Task { await ctl.fetchConnections() }
            }
        }) {
            ZStack {
                if active {
                    RoundedRectangle(cornerRadius: 11, style: .continuous)
                        .fill(AlmaTheme.primarySoft)
                        .overlay(
                            RoundedRectangle(cornerRadius: 11, style: .continuous)
                                .stroke(AlmaTheme.primaryRing, lineWidth: 0.9)
                        )
                        .matchedGeometryEffect(id: "railActive", in: railNS)
                }
                Image(systemName: active ? tab.activeIcon : tab.icon)
                    .font(.system(size: 16, weight: active ? .semibold : .regular))
                    .foregroundColor(active ? AlmaTheme.primary : AlmaTheme.fgMuted)
            }
            .frame(width: 40, height: 38)
            .contentShape(RoundedRectangle(cornerRadius: 11, style: .continuous))
        }
        .buttonStyle(QuietPressStyle())
        .help(tab.title)
        .accessibilityLabel(tab.title)
    }

    private var phaseDotColor: Color {
        switch ctl.phase {
        case .running:  return AlmaTheme.statusOk
        case .starting: return AlmaTheme.warn
        case .stopped:  return AlmaTheme.fgMuted.opacity(0.45)
        case .failed:   return AlmaTheme.danger
        }
    }

    private var phaseStatusText: String {
        switch ctl.phase {
        case .running:  return "已連線 · \(routeModeLongLabel(ctl.settings.routeMode))"
        case .starting: return "正在連線…"
        case .stopped:  return "未連線"
        case .failed:   return "連線異常"
        }
    }

    // MARK: - Page Host

    @ViewBuilder
    private var pageHost: some View {
        Group {
            switch ctl.activeTab {
            case .dashboard:   dashboardPage
            case .proxies:     proxiesPage
            case .rules:       rulesPage
            case .connections: connectionsPage
            case .logs:        logsPage
            case .settings:    settingsPage
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .transition(.opacity)
    }

    // MARK: - 1. Dashboard Page (Bettbox Bento Grid × Alma Calm Palette)

    private var dashboardPage: some View {
        ScrollView(.vertical, showsIndicators: false) {
            VStack(alignment: .leading, spacing: 12) {
                // Header
                HStack(spacing: 10) {
                    Text("首頁")
                        .font(.system(size: 20, weight: .semibold))
                        .foregroundColor(AlmaTheme.fg)

                    Text("v1.2")
                        .font(.system(size: 10, weight: .semibold, design: .monospaced))
                        .foregroundColor(AlmaTheme.fgMuted)
                        .padding(.horizontal, 6.5)
                        .padding(.vertical, 2)
                        .background(AlmaTheme.muted)
                        .clipShape(RoundedRectangle(cornerRadius: 5, style: .continuous))

                    Spacer()

                    if let prof = ctl.selectedProfile {
                        Button(action: { ctl.activeTab = .proxies }) {
                            HStack(spacing: 6) {
                                Circle()
                                    .fill(phaseDotColor)
                                    .frame(width: 6, height: 6)
                                if !prof.regionFlag.isEmpty {
                                    Text(prof.regionFlag).font(.system(size: 12))
                                }
                                Text(prof.name)
                                    .font(.system(size: 11.5, weight: .medium))
                                    .foregroundColor(AlmaTheme.fgSub)
                                    .lineLimit(1)
                                Image(systemName: "chevron.right")
                                    .font(.system(size: 9, weight: .semibold))
                                    .foregroundColor(AlmaTheme.fgMuted)
                            }
                            .padding(.horizontal, 10)
                            .padding(.vertical, 5)
                            .background(AlmaTheme.card)
                            .clipShape(Capsule())
                            .overlay(Capsule().stroke(AlmaTheme.border, lineWidth: 1))
                        }
                        .buttonStyle(QuietPressStyle())
                    }
                }
                .padding(.top, 18)
                .padding(.bottom, 2)

                if case .failed(let msg) = ctl.phase {
                    HStack(spacing: 8) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .font(.system(size: 12))
                            .foregroundColor(AlmaTheme.danger)
                        Text(msg)
                            .font(.system(size: 12))
                            .foregroundColor(AlmaTheme.danger)
                            .lineLimit(2)
                        Spacer()
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                    .background(AlmaTheme.danger.opacity(0.10))
                    .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 10, style: .continuous)
                            .stroke(AlmaTheme.danger.opacity(0.26), lineWidth: 0.8)
                    )
                }

                // Row 1: Running Mode (Bettbox OutboundModeV2) + Start/Uptime Control
                GeometryReader { geo in
                    let gap: CGFloat = 12
                    let leftW = (geo.size.width - gap) * 0.60
                    let rightW = geo.size.width - gap - leftW
                    HStack(spacing: gap) {
                        runningModeCard
                            .frame(width: leftW)
                        startStatusCard
                            .frame(width: rightW)
                    }
                }
                .frame(height: 104)
                .opacity(ctl.hasAnimatedEntry ? 1 : 0)
                .offset(y: ctl.hasAnimatedEntry ? 0 : 6)

                // Row 2: Live Speed Sparkline + Traffic Donut
                GeometryReader { geo in
                    let gap: CGFloat = 12
                    let leftW = (geo.size.width - gap) * 0.60
                    let rightW = geo.size.width - gap - leftW
                    HStack(spacing: gap) {
                        networkSpeedCard
                            .frame(width: leftW)
                        trafficUsageCard
                            .frame(width: rightW)
                    }
                }
                .frame(height: 124)
                .opacity(ctl.hasAnimatedEntry ? 1 : 0)
                .offset(y: ctl.hasAnimatedEntry ? 0 : 8)

                // Row 3: Network Detection (IP + Mask) + Active Connections + LAN & Memory
                GeometryReader { geo in
                    let gap: CGFloat = 12
                    let w1 = (geo.size.width - gap * 2) * 0.39
                    let w2 = (geo.size.width - gap * 2) * 0.32
                    let w3 = geo.size.width - gap * 2 - w1 - w2
                    HStack(spacing: gap) {
                        networkDetectionCard
                            .frame(width: w1)
                        activeConnectionsCard
                            .frame(width: w2)
                        lanAndMemoryCard
                            .frame(width: w3)
                    }
                }
                .frame(height: 132)
                .opacity(ctl.hasAnimatedEntry ? 1 : 0)
                .offset(y: ctl.hasAnimatedEntry ? 0 : 10)

                // Quick action footer row
                HStack(spacing: 8) {
                    quickFootButton("複製終端機指令", icon: "terminal") { ctl.copyTerminalEnv() }
                    quickFootButton("複製 SOCKS5 位址", icon: "doc.on.doc") { ctl.copyEndpoint() }
                    quickFootButton("Bettbox YAML", icon: "square.on.square") { ctl.copyBettboxYAML() }
                    Spacer()
                    Text(verbatim: "本地埠 :\(ctl.settings.listenPort)")
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundColor(AlmaTheme.fgMuted)
                }
                .padding(.top, 2)
                .padding(.bottom, 16)
            }
            .padding(.horizontal, 22)
        }
    }

    private func quickFootButton(_ title: String, icon: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 5) {
                Image(systemName: icon)
                    .font(.system(size: 10.5))
                Text(title)
                    .font(.system(size: 11, weight: .medium))
            }
            .foregroundColor(AlmaTheme.fgSub)
            .padding(.horizontal, 10)
            .padding(.vertical, 5.5)
            .background(AlmaTheme.card)
            .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).stroke(AlmaTheme.border, lineWidth: 1))
        }
        .buttonStyle(QuietPressStyle())
    }

    private var runningModeCard: some View {
        let canProxy = (ctl.phase == .running || ctl.systemProxyActive)
        return BentoCard(watermarkIcon: "arrow.triangle.branch", watermarkAngle: -10) {
            VStack(alignment: .leading, spacing: 12) {
                BentoHeader(icon: "arrow.triangle.branch", title: "運行模式") {
                    HStack(spacing: 6) {
                        StatusChip(label: "LAN", active: ctl.settings.allowLAN) {
                            ctl.settings.allowLAN.toggle()
                            ctl.saveSettings()
                            ctl.showToast(ctl.settings.allowLAN ? "已開啟區域網共享（重連生效）" : "已關閉區域網共享")
                        }
                        StatusChip(label: "系統代理", active: ctl.systemProxyActive, disabled: !canProxy) {
                            ctl.setSystemProxy(!ctl.systemProxyActive)
                        }
                    }
                }
                Spacer(minLength: 0)
                OutboundModeBar(currentMode: ctl.settings.routeMode) { mode in
                    ctl.setRouteMode(mode)
                }
            }
        }
    }

    private var startStatusCard: some View {
        BentoCard(watermarkIcon: "power", watermarkAngle: -16) {
            VStack(alignment: .leading, spacing: 6) {
                BentoHeader(icon: "clock", title: "啟動時間") {
                    Text(routeModeDisplayName(ctl.settings.routeMode))
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundColor(AlmaTheme.primary)
                        .padding(.horizontal, 6.5)
                        .padding(.vertical, 2)
                        .background(AlmaTheme.primarySoft)
                        .clipShape(RoundedRectangle(cornerRadius: 5, style: .continuous))
                }
                Spacer(minLength: 0)
                HStack(alignment: .center, spacing: 10) {
                    VStack(alignment: .leading, spacing: 3) {
                        if ctl.phase == .running {
                            Text(formatUptime(ctl.status?.uptime_sec ?? 0))
                                .font(.system(size: 20, weight: .semibold, design: .monospaced))
                                .monospacedDigit()
                                .foregroundColor(AlmaTheme.fg)
                        } else if ctl.phase == .starting {
                            Text("連線中…")
                                .font(.system(size: 16, weight: .semibold))
                                .foregroundColor(AlmaTheme.warn)
                        } else {
                            Text(ctl.selectedProfile == nil ? "請新增節點" : "準備就緒")
                                .font(.system(size: 16, weight: .semibold))
                                .foregroundColor(AlmaTheme.fg)
                        }
                        Text(ctl.selectedProfile?.server ?? "尚無可用節點")
                            .font(.system(size: 10.5, design: .monospaced))
                            .foregroundColor(AlmaTheme.fgMuted)
                            .lineLimit(1)
                    }
                    Spacer(minLength: 4)
                    CalmPowerButton(phase: ctl.phase, size: 42) {
                        if ctl.selectedProfile == nil {
                            ctl.beginAddNode()
                        } else {
                            ctl.toggle()
                        }
                    }
                    .padding(.trailing, -4)
                }
            }
        }
    }

    private var networkSpeedCard: some View {
        let rx = ctl.status?.rx_rate_bps ?? 0
        let tx = ctl.status?.tx_rate_bps ?? 0
        return BentoCard(watermarkIcon: "speedometer", watermarkAngle: -14) {
            VStack(alignment: .leading, spacing: 8) {
                BentoHeader(icon: "speedometer", title: "網絡速度") {
                    Button(action: { ctl.measurePing() }) {
                        HStack(spacing: 4) {
                            Image(systemName: "bolt.fill")
                                .font(.system(size: 9))
                            Text(ctl.pinging ? "測速中…" : (ctl.pingMs.map { "\($0) ms" } ?? "測速"))
                                .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                                .monospacedDigit()
                        }
                        .foregroundColor(ctl.pingMs.map { delayColor($0) } ?? AlmaTheme.primary)
                        .padding(.horizontal, 7.5)
                        .padding(.vertical, 2.5)
                        .background(AlmaTheme.muted)
                        .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
                    }
                    .buttonStyle(QuietPressStyle())
                    .disabled(ctl.phase != .running)
                    .opacity(ctl.phase == .running ? 1.0 : 0.55)
                }

                Spacer(minLength: 0)

                HStack(alignment: .bottom, spacing: 14) {
                    VStack(alignment: .leading, spacing: 5) {
                        HStack(alignment: .firstTextBaseline, spacing: 3) {
                            Image(systemName: "arrow.down")
                                .font(.system(size: 11, weight: .bold))
                                .foregroundColor(AlmaTheme.primary)
                            Text(formatRate(rx))
                                .font(.system(size: 18, weight: .semibold, design: .monospaced))
                                .monospacedDigit()
                                .foregroundColor(AlmaTheme.fg)
                                .lineLimit(1)
                        }
                        HStack(alignment: .firstTextBaseline, spacing: 3) {
                            Image(systemName: "arrow.up")
                                .font(.system(size: 9.5, weight: .semibold))
                                .foregroundColor(AlmaTheme.fgMuted)
                            Text(formatRate(tx))
                                .font(.system(size: 11.5, design: .monospaced))
                                .monospacedDigit()
                                .foregroundColor(AlmaTheme.fgMuted)
                                .lineLimit(1)
                        }
                    }
                    .frame(minWidth: 130, alignment: .leading)

                    SpeedSparklineView(values: ctl.rxHistory, color: AlmaTheme.primary, fillOpacity: 0.18)
                        .frame(height: 54)
                }
            }
        }
    }

    private var trafficUsageCard: some View {
        let up = ctl.status?.tx_bytes ?? 0
        let down = ctl.status?.rx_bytes ?? 0
        let total = up &+ down
        return BentoCard(watermarkIcon: "chart.pie", watermarkAngle: 10) {
            VStack(alignment: .leading, spacing: 8) {
                BentoHeader(icon: "chart.pie", title: "流量統計")
                Spacer(minLength: 0)
                HStack(spacing: 14) {
                    DonutChartView(upload: Double(up), download: Double(down), lineWidth: 8.5)
                        .frame(width: 60, height: 60)

                    VStack(alignment: .leading, spacing: 5.5) {
                        trafficLegendRow(color: AlmaTheme.primary, label: "上傳", value: formatBytes(up))
                        trafficLegendRow(color: AlmaTheme.chartAlt, label: "下載", value: formatBytes(down))
                        trafficLegendRow(color: AlmaTheme.fgMuted.opacity(0.45), label: "合計", value: formatBytes(total))
                    }
                }
            }
        }
    }

    private func trafficLegendRow(color: Color, label: String, value: String) -> some View {
        HStack(spacing: 5) {
            Circle().fill(color).frame(width: 6.5, height: 6.5)
            Text(label)
                .font(.system(size: 10.5))
                .foregroundColor(AlmaTheme.fgMuted)
            Spacer(minLength: 4)
            Text(value)
                .font(.system(size: 11, weight: .semibold, design: .monospaced))
                .monospacedDigit()
                .foregroundColor(AlmaTheme.fg)
                .lineLimit(1)
        }
    }

    private var networkDetectionCard: some View {
        let flag = ctl.ipInfo?.country_code.map { countryCodeToFlag($0) } ?? ""
        return BentoCard(watermarkIcon: "globe.asia.australia", watermarkAngle: -10) {
            VStack(alignment: .leading, spacing: 8) {
                BentoHeader(icon: "network", title: "網絡檢測", flagPrefix: flag) {
                    HStack(spacing: 5) {
                        Button(action: {
                            ctl.settings.ipMasked.toggle()
                            ctl.saveSettings()
                        }) {
                            Image(systemName: ctl.settings.ipMasked ? "eye.slash" : "eye")
                                .font(.system(size: 11))
                                .foregroundColor(AlmaTheme.fgMuted)
                                .frame(width: 22, height: 22)
                                .background(AlmaTheme.muted.opacity(0.75))
                                .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
                        }
                        .buttonStyle(QuietPressStyle())
                        .help(ctl.settings.ipMasked ? "顯示完整 IP" : "遮罩 IP 保護隱私")

                        Button(action: { ctl.checkIP() }) {
                            Image(systemName: "arrow.clockwise")
                                .font(.system(size: 10.5, weight: .medium))
                                .foregroundColor(AlmaTheme.primary)
                                .frame(width: 22, height: 22)
                                .background(AlmaTheme.primarySoft)
                                .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
                        }
                        .buttonStyle(QuietPressStyle())
                        .help("檢測出口 IP")
                    }
                }

                Spacer(minLength: 0)

                if ctl.checkingIP {
                    HStack(spacing: 6) {
                        ProgressView().controlSize(.small)
                        Text("正在檢測出口 IP…")
                            .font(.system(size: 11.5))
                            .foregroundColor(AlmaTheme.fgMuted)
                    }
                } else if let info = ctl.ipInfo, let ip = info.ip {
                    let displayIP = ctl.settings.ipMasked ? maskIP(ip) : ip
                    Text(displayIP)
                        .font(.system(size: 15, weight: .semibold, design: .monospaced))
                        .monospacedDigit()
                        .foregroundColor(AlmaTheme.fg)
                        .lineLimit(1)
                        .textSelection(.enabled)

                    let loc = [info.country, info.city].compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: " · ")
                    HStack(spacing: 5) {
                        Text("網絡正常")
                            .font(.system(size: 10.5, weight: .semibold))
                            .foregroundColor(AlmaTheme.statusOk)
                        if !loc.isEmpty {
                            Text("· \(loc)")
                                .font(.system(size: 10.5))
                                .foregroundColor(AlmaTheme.fgMuted)
                                .lineLimit(1)
                        }
                    }
                    if let org = info.org, !org.isEmpty {
                        Text(org)
                            .font(.system(size: 9.8))
                            .foregroundColor(AlmaTheme.fgMuted.opacity(0.85))
                            .lineLimit(1)
                    }
                } else if let err = ctl.ipError {
                    Text(err)
                        .font(.system(size: 12, weight: .medium))
                        .foregroundColor(AlmaTheme.danger)
                    Text("點擊右上角重新檢測")
                        .font(.system(size: 10.5))
                        .foregroundColor(AlmaTheme.fgMuted)
                } else {
                    Text(ctl.phase == .running ? "點擊檢測出口" : "尚未連線")
                        .font(.system(size: 14, weight: .semibold))
                        .foregroundColor(ctl.phase == .running ? AlmaTheme.fgSub : AlmaTheme.fgMuted)
                    Text(ctl.phase == .running ? "經由當前代理查詢 IP 與地區" : "啟動隧道後可檢測出口 IP")
                        .font(.system(size: 10.5))
                        .foregroundColor(AlmaTheme.fgMuted)
                        .lineLimit(1)
                }
            }
        }
        .contentShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
        .onTapGesture {
            if ctl.phase == .running && !ctl.checkingIP { ctl.checkIP() }
        }
    }

    private var activeConnectionsCard: some View {
        let active = ctl.status?.active_conns ?? 0
        let proxyC = ctl.status?.proxy_conns ?? 0
        let directC = ctl.status?.direct_conns ?? 0
        return BentoCard(watermarkIcon: "point.3.connected.trianglepath.dotted", watermarkAngle: -18) {
            VStack(alignment: .leading, spacing: 6) {
                BentoHeader(icon: "point.3.connected.trianglepath.dotted", title: "活躍連線") {
                    Image(systemName: "chevron.right")
                        .font(.system(size: 9.5, weight: .semibold))
                        .foregroundColor(AlmaTheme.fgMuted)
                }

                Text("\(active)")
                    .font(.system(size: 22, weight: .semibold, design: .monospaced))
                    .monospacedDigit()
                    .foregroundColor(AlmaTheme.fg)

                Text(verbatim: "代理 \(proxyC) · 直連 \(directC)")
                    .font(.system(size: 10.5, design: .monospaced))
                    .monospacedDigit()
                    .foregroundColor(AlmaTheme.fgMuted)
                    .lineLimit(1)

                Spacer(minLength: 4)

                CapsuleHistogramView(values: ctl.connHistory)
                    .frame(height: 28)
            }
        }
        .contentShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
        .onTapGesture {
            ctl.activeTab = .connections
            Task { await ctl.fetchConnections() }
        }
    }

    private var lanAndMemoryCard: some View {
        BentoCard(watermarkIcon: "memorychip", watermarkAngle: 12) {
            VStack(alignment: .leading, spacing: 6) {
                BentoHeader(icon: "memorychip", title: "記憶體與內網")
                Text(ctl.memMBDisplay)
                    .font(.system(size: 18, weight: .semibold, design: .monospaced))
                    .monospacedDigit()
                    .foregroundColor(AlmaTheme.fg)
                SpeedSparklineView(values: ctl.memHistory, color: AlmaTheme.statusOk, fillOpacity: 0.14)
                    .frame(height: 28)
                Spacer(minLength: 2)
                Button(action: { ctl.copyLANIP() }) {
                    HStack(spacing: 4) {
                        Image(systemName: "wifi")
                            .font(.system(size: 9.5))
                            .foregroundColor(AlmaTheme.fgMuted)
                        Text(ctl.lanIPDisplay)
                            .font(.system(size: 10.5, weight: .medium, design: .monospaced))
                            .foregroundColor(AlmaTheme.fgSub)
                            .lineLimit(1)
                        Spacer()
                        Image(systemName: "doc.on.doc")
                            .font(.system(size: 8.5))
                            .foregroundColor(AlmaTheme.fgMuted)
                    }
                    .padding(.horizontal, 7)
                    .padding(.vertical, 4)
                    .background(AlmaTheme.muted)
                    .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
                }
                .buttonStyle(QuietPressStyle())
                .help("點擊複製內網代理位址")
            }
        }
    }

    // MARK: - 2. Proxies Page (Bettbox 2-Column ProxyCard Grid)

    private var proxiesPage: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 8) {
                Text("節點")
                    .font(.system(size: 20, weight: .semibold))
                    .foregroundColor(AlmaTheme.fg)
                if !ctl.settings.profiles.isEmpty {
                    Text("\(ctl.settings.profiles.count)")
                        .font(.system(size: 11, weight: .semibold, design: .monospaced))
                        .foregroundColor(AlmaTheme.fgMuted)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background(AlmaTheme.muted)
                        .clipShape(Capsule())
                }
                Spacer()
                Button(action: { ctl.testAllNodes() }) {
                    HStack(spacing: 4) {
                        Image(systemName: "bolt.fill").font(.system(size: 10))
                        Text(ctl.batchTesting ? "測速中…" : "全部測速")
                            .font(.system(size: 11.5, weight: .medium))
                    }
                    .foregroundColor(AlmaTheme.primary)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 5.5)
                    .background(AlmaTheme.primarySoft)
                    .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                }
                .buttonStyle(QuietPressStyle())
                .disabled(ctl.settings.profiles.isEmpty || ctl.batchTesting)

                Button(action: { ctl.pasteFromClipboard() }) {
                    Text("貼上")
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundColor(AlmaTheme.fgSub)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 5.5)
                        .background(AlmaTheme.card)
                        .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                        .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).stroke(AlmaTheme.border, lineWidth: 1))
                }
                .buttonStyle(QuietPressStyle())

                Button(action: { ctl.beginAddNode() }) {
                    HStack(spacing: 4) {
                        Image(systemName: "plus").font(.system(size: 10.5, weight: .bold))
                        Text("新增")
                            .font(.system(size: 11.5, weight: .semibold))
                    }
                    .foregroundColor(AlmaTheme.primaryFg)
                    .padding(.horizontal, 11)
                    .padding(.vertical, 5.5)
                    .background(AlmaTheme.primary)
                    .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                }
                .buttonStyle(QuietPressStyle())
            }
            .padding(.top, 18)

            if ctl.settings.profiles.count >= 4 {
                HStack(spacing: 7) {
                    Image(systemName: "magnifyingglass")
                        .font(.system(size: 11.5))
                        .foregroundColor(AlmaTheme.fgMuted)
                    TextField("搜尋節點名稱、伺服器或 SNI…", text: $ctl.nodeSearch)
                        .textFieldStyle(.plain)
                        .font(.system(size: 12))
                        .foregroundColor(AlmaTheme.fg)
                    if !ctl.nodeSearch.isEmpty {
                        Button(action: { ctl.nodeSearch = "" }) {
                            Image(systemName: "xmark.circle.fill")
                                .font(.system(size: 11))
                                .foregroundColor(AlmaTheme.fgMuted)
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 7)
                .background(AlmaTheme.card)
                .clipShape(RoundedRectangle(cornerRadius: 9, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 9, style: .continuous).stroke(AlmaTheme.border, lineWidth: 1))
            }

            if ctl.filteredProfiles.isEmpty {
                VStack(spacing: 10) {
                    Image(systemName: "safari")
                        .font(.system(size: 32, weight: .light))
                        .foregroundColor(AlmaTheme.fgMuted.opacity(0.6))
                    Text(ctl.settings.profiles.isEmpty ? "尚未匯入任何節點" : "找不到符合的節點")
                        .font(.system(size: 13.5, weight: .medium))
                        .foregroundColor(AlmaTheme.fgSub)
                    Text("支援單條或批次多行貼上 veil22:// 連結")
                        .font(.system(size: 11.5))
                        .foregroundColor(AlmaTheme.fgMuted)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollView(.vertical, showsIndicators: false) {
                    LazyVGrid(columns: [GridItem(.flexible(), spacing: 11), GridItem(.flexible(), spacing: 11)], spacing: 11) {
                        ForEach(ctl.filteredProfiles) { prof in
                            proxyNodeCard(prof)
                        }
                    }
                    .padding(.bottom, 18)
                }
            }
        }
        .padding(.horizontal, 22)
    }

    private func proxyNodeCard(_ prof: NodeProfile) -> some View {
        let selected = (prof.id == ctl.selectedProfile?.id)
        let delay = ctl.nodeDelays[prof.id]
        return BentoCard(padding: 13, isSelected: selected) {
            VStack(alignment: .leading, spacing: 9) {
                HStack(spacing: 6) {
                    if !prof.regionFlag.isEmpty {
                        Text(prof.regionFlag).font(.system(size: 14))
                    }
                    Text(prof.name)
                        .font(.system(size: 13, weight: selected ? .semibold : .medium))
                        .foregroundColor(AlmaTheme.fg)
                        .lineLimit(1)
                    Spacer(minLength: 4)
                    if selected {
                        Circle()
                            .fill(ctl.phase == .running ? AlmaTheme.statusOk : AlmaTheme.primary)
                            .frame(width: 7.5, height: 7.5)
                    }
                }

                Text(verbatim: prof.sni.isEmpty ? prof.server : "\(prof.server) · \(prof.sni)")
                    .font(.system(size: 10.5, design: .monospaced))
                    .foregroundColor(AlmaTheme.fgMuted)
                    .lineLimit(1)

                HStack(spacing: 6) {
                    Text(prof.shortModeLabel)
                        .font(.system(size: 9.8, weight: .medium, design: .monospaced))
                        .foregroundColor(AlmaTheme.fgSub)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(AlmaTheme.muted)
                        .clipShape(RoundedRectangle(cornerRadius: 4.5, style: .continuous))

                    if prof.pq {
                        Text("PQ")
                            .font(.system(size: 9.5, weight: .semibold, design: .monospaced))
                            .foregroundColor(AlmaTheme.primary)
                            .padding(.horizontal, 5)
                            .padding(.vertical, 2)
                            .background(AlmaTheme.primarySoft)
                            .clipShape(RoundedRectangle(cornerRadius: 4.5, style: .continuous))
                    }

                    Spacer()

                    Button(action: { ctl.testNode(prof) }) {
                        if let d = delay {
                            if d == 0 {
                                Text("…")
                                    .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                                    .foregroundColor(AlmaTheme.warn)
                            } else if d < 0 {
                                Text("逾時")
                                    .font(.system(size: 10, weight: .semibold))
                                    .foregroundColor(AlmaTheme.danger)
                            } else {
                                Text("\(d) ms")
                                    .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                                    .monospacedDigit()
                                    .foregroundColor(delayColor(d))
                            }
                        } else {
                            Image(systemName: "bolt")
                                .font(.system(size: 10.5))
                                .foregroundColor(AlmaTheme.fgMuted)
                        }
                    }
                    .buttonStyle(.plain)
                    .help("測試此節點延遲")

                    Menu {
                        Button("編輯節點") { ctl.beginEditNode(prof) }
                        Button("複製 veil22:// 連結") { ctl.copyProfileURI(prof) }
                        Button("測試延遲") { ctl.testNode(prof) }
                        Divider()
                        Button("刪除節點", role: .destructive) { ctl.deleteProfile(prof) }
                    } label: {
                        Image(systemName: "ellipsis")
                            .font(.system(size: 11))
                            .foregroundColor(AlmaTheme.fgMuted)
                            .frame(width: 20, height: 18)
                    }
                    .menuStyle(.borderlessButton)
                    .fixedSize()
                }
            }
        }
        .contentShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
        .onTapGesture { ctl.selectProfile(prof) }
    }

    // MARK: - 3. Rules Page (Bettbox-Aligned Split Config & Custom Rules)

    private var rulesPage: some View {
        ScrollView(.vertical, showsIndicators: false) {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 8) {
                    Text("分流規則")
                        .font(.system(size: 20, weight: .semibold))
                        .foregroundColor(AlmaTheme.fg)
                    Spacer()
                    Button(action: { ctl.importRulesFromFile() }) {
                        HStack(spacing: 4) {
                            Image(systemName: "square.and.arrow.down").font(.system(size: 10.5))
                            Text("匯入規則檔")
                                .font(.system(size: 11.5, weight: .medium))
                        }
                        .foregroundColor(AlmaTheme.fgSub)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 5)
                        .background(AlmaTheme.card)
                        .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                        .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).stroke(AlmaTheme.border, lineWidth: 1))
                    }
                    .buttonStyle(QuietPressStyle())
                }
                .padding(.top, 18)

                // Built-in stats + mode sync
                BentoCard(padding: 13) {
                    VStack(alignment: .leading, spacing: 10) {
                        HStack(spacing: 8) {
                            statPill("CN IPv4", "\(ctl.status?.cn_ipv4_ranges ?? 4119) 段")
                            statPill("CN IPv6", "\(ctl.status?.cn_ipv6_ranges ?? 2015) 段")
                            statPill("內建域名", "\(ctl.status?.cn_domain_count ?? 360)+")
                            statPill("自訂規則", "\(ctl.customRuleCount) 條")
                            Spacer()
                        }
                        OutboundModeBar(currentMode: ctl.settings.routeMode, compact: true) { mode in
                            ctl.setRouteMode(mode)
                        }
                    }
                }

                // Bettbox-style visual rule toggles (live hot-reload)
                BentoCard(padding: 14) {
                    VStack(alignment: .leading, spacing: 10) {
                        BentoHeader(icon: "switch.2", title: "快捷分流選項（即時熱生效）")
                        LazyVGrid(columns: [GridItem(.flexible(), spacing: 12), GridItem(.flexible(), spacing: 12)], spacing: 9) {
                            ruleToggle("Apple 大陸直連", sub: "App Store / iCloud CN CDN", isOn: Binding(
                                get: { ctl.settings.ruleOptions.apple_cn_direct },
                                set: { ctl.settings.ruleOptions.apple_cn_direct = $0; ctl.pushRuleOptions(toastMsg: "已更新 Apple 直連") }
                            ))
                            ruleToggle("Microsoft 大陸直連", sub: "Windows Update / Office CDN", isOn: Binding(
                                get: { ctl.settings.ruleOptions.microsoft_cn_direct },
                                set: { ctl.settings.ruleOptions.microsoft_cn_direct = $0; ctl.pushRuleOptions(toastMsg: "已更新 Microsoft 直連") }
                            ))
                            ruleToggle("遊戲與下載直連", sub: "Steam CN / Blizzard / NVIDIA", isOn: Binding(
                                get: { ctl.settings.ruleOptions.games_cn_direct },
                                set: { ctl.settings.ruleOptions.games_cn_direct = $0; ctl.pushRuleOptions(toastMsg: "已更新遊戲下載直連") }
                            ))
                            ruleToggle("Synology 直連", sub: "QuickConnect / NAS", isOn: Binding(
                                get: { ctl.settings.ruleOptions.synology_direct },
                                set: { ctl.settings.ruleOptions.synology_direct = $0; ctl.pushRuleOptions(toastMsg: "已更新 Synology 直連") }
                            ))
                            ruleToggle("攔截 QUIC (UDP:443)", sub: "參考 Bettbox 預設，避免 UDP 限速", isOn: Binding(
                                get: { ctl.settings.ruleOptions.block_quic },
                                set: { ctl.settings.ruleOptions.block_quic = $0; ctl.pushRuleOptions(toastMsg: $0 ? "已攔截 QUIC" : "已放行 QUIC") }
                            ))
                            ruleToggle("廣告追蹤攔截", sub: "常見廣告域直接 NXDOMAIN / 403", isOn: Binding(
                                get: { ctl.settings.ruleOptions.adblock },
                                set: { ctl.settings.ruleOptions.adblock = $0; ctl.pushRuleOptions(toastMsg: $0 ? "已開啟廣告攔截" : "已關閉廣告攔截") }
                            ))
                            ruleToggle("繞過區網與私有地址", sub: "10/8 · 172.16/12 · 192.168/16", isOn: Binding(
                                get: { ctl.settings.ruleOptions.bypass_private },
                                set: { ctl.settings.ruleOptions.bypass_private = $0; ctl.pushRuleOptions(toastMsg: "已更新區網繞過") }
                            ))
                        }
                    }
                }

                // Rule hit tester
                BentoCard(padding: 13) {
                    VStack(alignment: .leading, spacing: 8) {
                        BentoHeader(icon: "magnifyingglass", title: "分流命中測試")
                        HStack(spacing: 8) {
                            TextField("輸入域名或 IP，例如 chatgpt.com、weixin.qq.com", text: $ctl.ruleTestInput)
                                .textFieldStyle(.plain)
                                .font(.system(size: 11.5, design: .monospaced))
                                .foregroundColor(AlmaTheme.fg)
                                .padding(.horizontal, 10)
                                .padding(.vertical, 6.5)
                                .background(AlmaTheme.muted)
                                .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                                .onSubmit { ctl.runRuleTest() }

                            Picker("", selection: $ctl.ruleTestProto) {
                                Text("TCP").tag("tcp")
                                Text("UDP").tag("udp")
                            }
                            .pickerStyle(.segmented)
                            .labelsHidden()
                            .frame(width: 92)

                            Button("測試") { ctl.runRuleTest() }
                                .buttonStyle(QuietPressStyle())
                                .font(.system(size: 11.5, weight: .semibold))
                                .foregroundColor(AlmaTheme.primaryFg)
                                .padding(.horizontal, 12)
                                .padding(.vertical, 6.5)
                                .background(AlmaTheme.primary)
                                .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                        }

                        if let res = ctl.ruleTestResult, res.ok {
                            HStack(spacing: 8) {
                                Text(res.target ?? "")
                                    .font(.system(size: 11, design: .monospaced))
                                    .foregroundColor(AlmaTheme.fgSub)
                                RouteActionBadge(action: res.action ?? "proxy", rule: res.rule ?? "")
                                Spacer()
                                Text("模式：\(routeModeDisplayName(res.mode ?? ctl.settings.routeMode))")
                                    .font(.system(size: 10.5))
                                    .foregroundColor(AlmaTheme.fgMuted)
                            }
                            .padding(.top, 2)
                        }
                    }
                }

                // Custom Clash / Bettbox Rules Editor
                BentoCard(padding: 14) {
                    VStack(alignment: .leading, spacing: 9) {
                        BentoHeader(icon: "doc.text", title: "自訂規則（相容 Clash / Bettbox 語法，優先於內建表）") {
                            Button("套用熱更新") { ctl.applyCustomRulesText() }
                                .buttonStyle(QuietPressStyle())
                                .font(.system(size: 11, weight: .semibold))
                                .foregroundColor(AlmaTheme.primaryFg)
                                .padding(.horizontal, 10)
                                .padding(.vertical, 4)
                                .background(AlmaTheme.primary)
                                .clipShape(RoundedRectangle(cornerRadius: 6.5, style: .continuous))
                        }

                        HStack(spacing: 7) {
                            TextField("快速新增域名或 CIDR（如 example.com）", text: $ctl.quickRuleDomain)
                                .textFieldStyle(.plain)
                                .font(.system(size: 11.5, design: .monospaced))
                                .foregroundColor(AlmaTheme.fg)
                                .padding(.horizontal, 9)
                                .padding(.vertical, 5.5)
                                .background(AlmaTheme.muted)
                                .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
                                .onSubmit { ctl.addQuickCustomRule() }

                            Picker("", selection: $ctl.quickRuleAction) {
                                Text("直連").tag("DIRECT")
                                Text("代理").tag("PROXY")
                                Text("攔截").tag("REJECT")
                            }
                            .labelsHidden()
                            .frame(width: 78)

                            Button("+ 加入") { ctl.addQuickCustomRule() }
                                .buttonStyle(QuietPressStyle())
                                .font(.system(size: 11, weight: .medium))
                                .foregroundColor(AlmaTheme.primary)
                                .padding(.horizontal, 9)
                                .padding(.vertical, 5.5)
                                .background(AlmaTheme.primarySoft)
                                .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
                        }

                        TextEditor(text: $ctl.customRulesText)
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundColor(AlmaTheme.fg)
                            .scrollContentBackground(.hidden)
                            .padding(8)
                            .frame(height: 110)
                            .background(AlmaTheme.muted)
                            .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))

                        Text("支援 DOMAIN、DOMAIN-SUFFIX、DOMAIN-KEYWORD、IP-CIDR、DST-PORT，可直接貼上 YAML `- 'DOMAIN-SUFFIX,foo.com,DIRECT'`。")
                            .font(.system(size: 10.2))
                            .foregroundColor(AlmaTheme.fgMuted)
                    }
                }

                // System Proxy Bypass Domains (Bettbox defaultBypassDomain)
                BentoCard(padding: 14) {
                    VStack(alignment: .leading, spacing: 8) {
                        BentoHeader(icon: "shield.lefthalf.filled", title: "系統代理排除網域（規則模式生效）") {
                            HStack(spacing: 6) {
                                Button("還原預設") { ctl.resetBypassDomains() }
                                    .buttonStyle(QuietPressStyle())
                                    .font(.system(size: 10.5))
                                    .foregroundColor(AlmaTheme.fgMuted)
                                Button("儲存") { ctl.applyBypassDomains() }
                                    .buttonStyle(QuietPressStyle())
                                    .font(.system(size: 10.5, weight: .semibold))
                                    .foregroundColor(AlmaTheme.primary)
                                    .padding(.horizontal, 9)
                                    .padding(.vertical, 3.5)
                                    .background(AlmaTheme.primarySoft)
                                    .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
                            }
                        }
                        TextEditor(text: $ctl.bypassDomainsText)
                            .font(.system(size: 10.5, design: .monospaced))
                            .foregroundColor(AlmaTheme.fg)
                            .scrollContentBackground(.hidden)
                            .padding(8)
                            .frame(height: 76)
                            .background(AlmaTheme.muted)
                            .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                    }
                }
                .padding(.bottom, 18)
            }
            .padding(.horizontal, 22)
        }
    }

    private func statPill(_ label: String, _ value: String) -> some View {
        HStack(spacing: 5) {
            Text(label)
                .font(.system(size: 10.5))
                .foregroundColor(AlmaTheme.fgMuted)
            Text(value)
                .font(.system(size: 10.8, weight: .semibold, design: .monospaced))
                .foregroundColor(AlmaTheme.fg)
        }
        .padding(.horizontal, 8.5)
        .padding(.vertical, 4)
        .background(AlmaTheme.muted)
        .clipShape(RoundedRectangle(cornerRadius: 6.5, style: .continuous))
    }

    private func ruleToggle(_ title: String, sub: String, isOn: Binding<Bool>) -> some View {
        HStack(spacing: 8) {
            VStack(alignment: .leading, spacing: 1.5) {
                Text(title)
                    .font(.system(size: 12, weight: .medium))
                    .foregroundColor(AlmaTheme.fg)
                    .lineLimit(1)
                Text(sub)
                    .font(.system(size: 10))
                    .foregroundColor(AlmaTheme.fgMuted)
                    .lineLimit(1)
            }
            Spacer(minLength: 4)
            Toggle("", isOn: isOn)
                .labelsHidden()
                .toggleStyle(.switch)
                .tint(AlmaTheme.primary)
                .controlSize(.small)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
        .background(AlmaTheme.muted.opacity(0.6))
        .clipShape(RoundedRectangle(cornerRadius: 9, style: .continuous))
    }

    // MARK: - 4. Connections Page

    private var connectionsPage: some View {
        VStack(alignment: .leading, spacing: 11) {
            HStack(spacing: 8) {
                Text("連線記錄")
                    .font(.system(size: 20, weight: .semibold))
                    .foregroundColor(AlmaTheme.fg)
                Spacer()
                Button(action: { Task { await ctl.fetchConnections() } }) {
                    Image(systemName: "arrow.clockwise")
                        .font(.system(size: 11.5))
                        .foregroundColor(AlmaTheme.fgSub)
                        .frame(width: 28, height: 26)
                        .background(AlmaTheme.card)
                        .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
                        .overlay(RoundedRectangle(cornerRadius: 7, style: .continuous).stroke(AlmaTheme.border, lineWidth: 1))
                }
                .buttonStyle(QuietPressStyle())
                Button("清空") { ctl.clearConnections() }
                    .buttonStyle(QuietPressStyle())
                    .font(.system(size: 11.5, weight: .medium))
                    .foregroundColor(AlmaTheme.fgMuted)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 5)
                    .background(AlmaTheme.card)
                    .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: 7, style: .continuous).stroke(AlmaTheme.border, lineWidth: 1))
            }
            .padding(.top, 18)

            HStack(spacing: 8) {
                filterChip("全部", key: "all", current: ctl.connFilter) { ctl.connFilter = $0 }
                filterChip("代理 \(ctl.status?.proxy_conns ?? 0)", key: "proxy", current: ctl.connFilter) { ctl.connFilter = $0 }
                filterChip("直連 \(ctl.status?.direct_conns ?? 0)", key: "direct", current: ctl.connFilter) { ctl.connFilter = $0 }
                filterChip("攔截 \(ctl.status?.reject_conns ?? 0)", key: "reject", current: ctl.connFilter) { ctl.connFilter = $0 }
                Spacer()
                HStack(spacing: 5) {
                    Image(systemName: "magnifyingglass")
                        .font(.system(size: 10.5))
                        .foregroundColor(AlmaTheme.fgMuted)
                    TextField("過濾目標或規則", text: $ctl.connSearch)
                        .textFieldStyle(.plain)
                        .font(.system(size: 11))
                        .foregroundColor(AlmaTheme.fg)
                        .frame(width: 140)
                }
                .padding(.horizontal, 8)
                .padding(.vertical, 4.5)
                .background(AlmaTheme.card)
                .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 7, style: .continuous).stroke(AlmaTheme.border, lineWidth: 1))
            }

            if ctl.filteredConnections.isEmpty {
                VStack(spacing: 8) {
                    Image(systemName: "point.3.connected.trianglepath.dotted")
                        .font(.system(size: 28, weight: .light))
                        .foregroundColor(AlmaTheme.fgMuted.opacity(0.6))
                    Text(ctl.phase == .running ? "暫無符合的連線記錄" : "啟動連線後會即時顯示分流去向")
                        .font(.system(size: 12.5))
                        .foregroundColor(AlmaTheme.fgMuted)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollView(.vertical, showsIndicators: true) {
                    LazyVStack(spacing: 0) {
                        ForEach(Array(ctl.filteredConnections.enumerated()), id: \.element.id) { idx, rec in
                            if idx > 0 {
                                Rectangle().fill(AlmaTheme.borderSoft).frame(height: 0.75)
                            }
                            HStack(spacing: 10) {
                                Text(rec.time)
                                    .font(.system(size: 10, design: .monospaced))
                                    .foregroundColor(AlmaTheme.fgMuted)
                                    .frame(width: 54, alignment: .leading)
                                Text(rec.network.uppercased())
                                    .font(.system(size: 9.5, weight: .semibold, design: .monospaced))
                                    .foregroundColor(AlmaTheme.fgSub)
                                    .frame(width: 34)
                                    .padding(.vertical, 1.5)
                                    .background(AlmaTheme.muted)
                                    .clipShape(RoundedRectangle(cornerRadius: 4, style: .continuous))
                                Text(rec.target)
                                    .font(.system(size: 11.5, design: .monospaced))
                                    .foregroundColor(AlmaTheme.fg)
                                    .lineLimit(1)
                                    .textSelection(.enabled)
                                Spacer()
                                RouteActionBadge(action: rec.action, rule: rec.rule)
                            }
                            .padding(.horizontal, 12)
                            .padding(.vertical, 7.5)
                        }
                    }
                    .background(AlmaTheme.card)
                    .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).stroke(AlmaTheme.border, lineWidth: 1))
                    .padding(.bottom, 16)
                }
            }
        }
        .padding(.horizontal, 22)
    }

    // MARK: - 5. Logs Page

    private var logsPage: some View {
        VStack(alignment: .leading, spacing: 11) {
            HStack(spacing: 8) {
                Text("執行日誌")
                    .font(.system(size: 20, weight: .semibold))
                    .foregroundColor(AlmaTheme.fg)
                Spacer()
                Button("複製") { ctl.copyLogs() }
                    .buttonStyle(QuietPressStyle())
                    .font(.system(size: 11.5, weight: .medium))
                    .foregroundColor(AlmaTheme.primary)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 5)
                    .background(AlmaTheme.primarySoft)
                    .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
                Button("清空") { ctl.clearLogs() }
                    .buttonStyle(QuietPressStyle())
                    .font(.system(size: 11.5, weight: .medium))
                    .foregroundColor(AlmaTheme.fgMuted)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 5)
                    .background(AlmaTheme.card)
                    .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: 7, style: .continuous).stroke(AlmaTheme.border, lineWidth: 1))
            }
            .padding(.top, 18)

            HStack(spacing: 7) {
                filterChip("全部", key: "all", current: ctl.logFilter) { ctl.logFilter = $0 }
                filterChip("連線", key: "conn", current: ctl.logFilter) { ctl.logFilter = $0 }
                filterChip("分流", key: "route", current: ctl.logFilter) { ctl.logFilter = $0 }
                filterChip("錯誤", key: "err", current: ctl.logFilter) { ctl.logFilter = $0 }
                Spacer()
            }

            ScrollView(.vertical, showsIndicators: true) {
                LazyVStack(alignment: .leading, spacing: 3.5) {
                    let lines = ctl.filteredLogs
                    if lines.isEmpty {
                        Text("（暫無日誌）")
                            .font(.system(size: 11.5, design: .monospaced))
                            .foregroundColor(AlmaTheme.fgMuted)
                            .padding(14)
                    } else {
                        ForEach(Array(lines.enumerated()), id: \.offset) { _, line in
                            Text(line)
                                .font(.system(size: 10.8, design: .monospaced))
                                .foregroundColor(logLineColor(line))
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    }
                }
                .padding(12)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(AlmaTheme.card)
            .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).stroke(AlmaTheme.border, lineWidth: 1))
            .padding(.bottom, 16)
        }
        .padding(.horizontal, 22)
    }

    private func logLineColor(_ line: String) -> Color {
        let l = line.lowercased()
        if l.contains("err") || l.contains("fail") || l.contains("失敗") { return AlmaTheme.danger }
        if l.contains("[connected]") { return AlmaTheme.statusOk }
        if l.contains("[route]") || l.contains("[rules]") { return AlmaTheme.primary }
        return AlmaTheme.fgSub
    }

    private func filterChip(_ title: String, key: String, current: String, onTap: @escaping (String) -> Void) -> some View {
        let active = (key == current)
        return Button(action: { onTap(key) }) {
            Text(title)
                .font(.system(size: 11, weight: active ? .semibold : .medium))
                .foregroundColor(active ? AlmaTheme.primary : AlmaTheme.fgMuted)
                .padding(.horizontal, 10)
                .padding(.vertical, 4.5)
                .background(active ? AlmaTheme.primarySoft : AlmaTheme.card)
                .clipShape(Capsule())
                .overlay(Capsule().stroke(active ? AlmaTheme.primaryRing : AlmaTheme.border, lineWidth: 0.9))
        }
        .buttonStyle(QuietPressStyle())
    }

    // MARK: - 6. Settings Page (Grouped Alma Clean Cards)

    private var settingsPage: some View {
        ScrollView(.vertical, showsIndicators: false) {
            VStack(alignment: .leading, spacing: 12) {
                Text("設定")
                    .font(.system(size: 20, weight: .semibold))
                    .foregroundColor(AlmaTheme.fg)
                    .padding(.top, 18)

                // Appearance
                BentoCard(padding: 14) {
                    VStack(alignment: .leading, spacing: 10) {
                        BentoHeader(icon: "paintbrush", title: "外觀主題")
                        HStack {
                            Text("色彩模式")
                                .font(.system(size: 12.5))
                                .foregroundColor(AlmaTheme.fgSub)
                            Spacer()
                            HStack(spacing: 5) {
                                themeBtn("跟隨系統", key: "system")
                                themeBtn("淺色", key: "light")
                                themeBtn("深色", key: "dark")
                            }
                        }
                    }
                }

                // Proxy & Network
                BentoCard(padding: 14) {
                    VStack(alignment: .leading, spacing: 10) {
                        BentoHeader(icon: "network", title: "代理與網路")

                        HStack {
                            Text("本地混合埠號（SOCKS5 + HTTP）")
                                .font(.system(size: 12.5))
                                .foregroundColor(AlmaTheme.fgSub)
                            Spacer()
                            TextField("10808", text: $ctl.portText)
                                .textFieldStyle(.plain)
                                .multilineTextAlignment(.trailing)
                                .font(.system(size: 12, weight: .semibold, design: .monospaced))
                                .foregroundColor(AlmaTheme.fg)
                                .padding(.horizontal, 9)
                                .padding(.vertical, 4.5)
                                .frame(width: 78)
                                .background(AlmaTheme.muted)
                                .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
                                .onChange(of: ctl.portText) { v in
                                    if let n = Int(v), n >= 1024 && n <= 65535 {
                                        ctl.settings.listenPort = n
                                        ctl.saveSettings()
                                    }
                                }
                        }

                        Rectangle().fill(AlmaTheme.borderSoft).frame(height: 0.75)

                        HStack {
                            VStack(alignment: .leading, spacing: 1.5) {
                                Text("允許區域網連線 (LAN)")
                                    .font(.system(size: 12.5))
                                    .foregroundColor(AlmaTheme.fgSub)
                                Text(verbatim: "其他裝置可連 \(ctl.lanIPDisplay):\(ctl.settings.listenPort)")
                                    .font(.system(size: 10.5, design: .monospaced))
                                    .foregroundColor(AlmaTheme.fgMuted)
                            }
                            Spacer()
                            Toggle("", isOn: Binding(
                                get: { ctl.settings.allowLAN },
                                set: { ctl.settings.allowLAN = $0; ctl.saveSettings() }
                            ))
                            .labelsHidden().toggleStyle(.switch).tint(AlmaTheme.primary).controlSize(.small)
                        }

                        Rectangle().fill(AlmaTheme.borderSoft).frame(height: 0.75)

                        HStack {
                            Text("連線後自動開啟 macOS 系統代理")
                                .font(.system(size: 12.5))
                                .foregroundColor(AlmaTheme.fgSub)
                            Spacer()
                            Toggle("", isOn: Binding(
                                get: { ctl.settings.autoSetSystemProxy },
                                set: { ctl.settings.autoSetSystemProxy = $0; ctl.saveSettings() }
                            ))
                            .labelsHidden().toggleStyle(.switch).tint(AlmaTheme.primary).controlSize(.small)
                        }
                    }
                }

                // Performance
                BentoCard(padding: 14) {
                    VStack(alignment: .leading, spacing: 10) {
                        BentoHeader(icon: "gauge.with.dots.needle.67percent", title: "傳輸性能") {
                            if ctl.phase == .running {
                                Button("套用並重啟") { ctl.restart() }
                                    .buttonStyle(QuietPressStyle())
                                    .font(.system(size: 11, weight: .semibold))
                                    .foregroundColor(AlmaTheme.primary)
                            }
                        }
                        intChoiceRow("並發外層連線", options: [1, 2, 4, 8], suffix: "", current: ctl.settings.poolConnections) {
                            ctl.settings.poolConnections = $0; ctl.saveSettings()
                        }
                        Rectangle().fill(AlmaTheme.borderSoft).frame(height: 0.75)
                        intChoiceRow("單流滑動窗口", options: [4, 8, 16], suffix: "M", current: ctl.settings.streamWindowMB) {
                            ctl.settings.streamWindowMB = $0; ctl.saveSettings()
                        }
                    }
                }

                // DNS & Delay Test URL (Bettbox presets)
                BentoCard(padding: 14) {
                    VStack(alignment: .leading, spacing: 10) {
                        BentoHeader(icon: "server.rack", title: "DNS 與測速預設")
                        HStack(spacing: 8) {
                            Text("直連 DNS")
                                .font(.system(size: 12.5))
                                .foregroundColor(AlmaTheme.fgSub)
                            TextField("223.5.5.5, 119.29.29.29", text: $ctl.directDNSText)
                                .textFieldStyle(.plain)
                                .font(.system(size: 11.5, design: .monospaced))
                                .foregroundColor(AlmaTheme.fg)
                                .padding(.horizontal, 9)
                                .padding(.vertical, 5)
                                .background(AlmaTheme.muted)
                                .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
                                .onSubmit { ctl.applyDirectDNS() }
                            Button("套用") { ctl.applyDirectDNS() }
                                .buttonStyle(QuietPressStyle())
                                .font(.system(size: 11, weight: .semibold))
                                .foregroundColor(AlmaTheme.primary)
                                .padding(.horizontal, 10)
                                .padding(.vertical, 5)
                                .background(AlmaTheme.primarySoft)
                                .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
                        }

                        Rectangle().fill(AlmaTheme.borderSoft).frame(height: 0.75)

                        HStack(spacing: 6) {
                            Text("測速網址")
                                .font(.system(size: 12.5))
                                .foregroundColor(AlmaTheme.fgSub)
                            Spacer()
                            ForEach(bettboxPresetTestURLs, id: \.1) { item in
                                let active = (ctl.settings.testURL == item.1)
                                Button(item.0) {
                                    ctl.settings.testURL = item.1
                                    ctl.saveSettings()
                                    ctl.showToast("已切換測速網址：\(item.0)")
                                }
                                .buttonStyle(QuietPressStyle())
                                .font(.system(size: 10.5, weight: active ? .semibold : .medium))
                                .foregroundColor(active ? AlmaTheme.primaryFg : AlmaTheme.fgMuted)
                                .padding(.horizontal, 8)
                                .padding(.vertical, 4)
                                .background(active ? AlmaTheme.primary : AlmaTheme.muted)
                                .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
                            }
                        }
                    }
                }

                // Backup & Bettbox interop
                BentoCard(padding: 14) {
                    VStack(alignment: .leading, spacing: 10) {
                        BentoHeader(icon: "externaldrive", title: "配置備份與 Bettbox 串接")
                        HStack(spacing: 8) {
                            quickFootButton("匯出 JSON 備份", icon: "square.and.arrow.up") { ctl.exportBackupJSON() }
                            quickFootButton("還原 JSON 備份", icon: "square.and.arrow.down") { ctl.importBackupJSON() }
                            quickFootButton("複製 Bettbox YAML 節點", icon: "doc.on.doc") { ctl.copyBettboxYAML() }
                            Spacer()
                        }
                        Text("若想直接在 Bettbox 的分流／全局規則裡呼叫 Veil22，複製 YAML 貼到 Bettbox 覆寫即可（本機 SOCKS5 + UDP）。")
                            .font(.system(size: 10.5))
                            .foregroundColor(AlmaTheme.fgMuted)
                    }
                }

                HStack {
                    Text("Veil22 v1.2.0 · Alma × Bettbox UI · 關閉視窗後保留於選單列")
                        .font(.system(size: 11))
                        .foregroundColor(AlmaTheme.fgMuted)
                    Spacer()
                    Button("完全結束 Veil22") {
                        ctl.shutdownForQuit()
                        NSApplication.shared.terminate(nil)
                    }
                    .buttonStyle(QuietPressStyle())
                    .font(.system(size: 11, weight: .medium))
                    .foregroundColor(AlmaTheme.danger)
                }
                .padding(.top, 2)
                .padding(.bottom, 18)
            }
            .padding(.horizontal, 22)
        }
    }

    private func themeBtn(_ label: String, key: String) -> some View {
        let active = (ctl.settings.themeMode == key)
        return Button(label) { ctl.setThemeMode(key) }
            .buttonStyle(QuietPressStyle())
            .font(.system(size: 11, weight: active ? .semibold : .medium))
            .foregroundColor(active ? AlmaTheme.primaryFg : AlmaTheme.fgMuted)
            .padding(.horizontal, 10)
            .padding(.vertical, 4.5)
            .background(active ? AlmaTheme.primary : AlmaTheme.muted)
            .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
    }

    private func intChoiceRow(_ title: String, options: [Int], suffix: String, current: Int, onPick: @escaping (Int) -> Void) -> some View {
        HStack {
            Text(title)
                .font(.system(size: 12.5))
                .foregroundColor(AlmaTheme.fgSub)
            Spacer()
            HStack(spacing: 5) {
                ForEach(options, id: \.self) { val in
                    let active = (val == current)
                    Button(action: { onPick(val) }) {
                        Text(verbatim: "\(val)\(suffix)")
                            .font(.system(size: 11, weight: .semibold, design: .monospaced))
                            .foregroundColor(active ? AlmaTheme.primaryFg : AlmaTheme.fgMuted)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 4)
                            .background(active ? AlmaTheme.primary : AlmaTheme.muted)
                            .clipShape(RoundedRectangle(cornerRadius: 6.5, style: .continuous))
                    }
                    .buttonStyle(QuietPressStyle())
                }
            }
        }
    }

    // MARK: - Add / Edit Node Modal Overlay

    private var importModalOverlay: some View {
        ZStack {
            Color.black.opacity(0.28)
                .ignoresSafeArea()
                .onTapGesture { ctl.showImport = false }

            VStack(alignment: .leading, spacing: 11) {
                Text(ctl.editingProfileID == nil ? "新增節點" : "編輯節點")
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundColor(AlmaTheme.fg)

                TextField("備註名稱（可留空，批次匯入時自動取 # 名稱）", text: $ctl.importName)
                    .textFieldStyle(.plain)
                    .font(.system(size: 12))
                    .foregroundColor(AlmaTheme.fg)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 7.5)
                    .background(AlmaTheme.muted)
                    .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))

                TextEditor(text: $ctl.importURI)
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundColor(AlmaTheme.fg)
                    .scrollContentBackground(.hidden)
                    .padding(8)
                    .frame(height: 92)
                    .background(AlmaTheme.muted)
                    .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                    .overlay(alignment: .topLeading) {
                        if ctl.importURI.isEmpty {
                            Text("veil22://...（可一次貼上多行連結）")
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundColor(AlmaTheme.fgMuted.opacity(0.75))
                                .padding(.top, 12)
                                .padding(.leading, 13)
                                .allowsHitTesting(false)
                        }
                    }

                HStack(spacing: 8) {
                    Button("從剪貼簿貼上") {
                        if let s = NSPasteboard.general.string(forType: .string) {
                            ctl.importURI = s
                        }
                    }
                    .buttonStyle(QuietPressStyle())
                    .font(.system(size: 11.5))
                    .foregroundColor(AlmaTheme.primary)

                    Spacer()

                    Button("取消") {
                        ctl.editingProfileID = nil
                        ctl.showImport = false
                    }
                    .buttonStyle(QuietPressStyle())
                    .font(.system(size: 12))
                    .foregroundColor(AlmaTheme.fgMuted)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 5.5)

                    Button("儲存") {
                        _ = ctl.saveImportModal()
                    }
                    .buttonStyle(QuietPressStyle())
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundColor(AlmaTheme.primaryFg)
                    .padding(.horizontal, 14)
                    .padding(.vertical, 5.5)
                    .background(AlmaTheme.primary)
                    .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                }
            }
            .padding(18)
            .frame(width: 400)
            .background(AlmaTheme.card)
            .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 16, style: .continuous).stroke(AlmaTheme.border, lineWidth: 1))
            .shadow(color: Color.black.opacity(0.18), radius: 24, y: 10)
        }
    }
}
