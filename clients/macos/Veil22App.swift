import AppKit
import SwiftUI

// MARK: - Quick Menu Bar Popover (Alma Minimal × 3-Way Mode Switcher + Jump to Main Window)

struct PopoverView: View {
    @ObservedObject var ctl: VeilController

    private var dotColor: Color {
        switch ctl.phase {
        case .running:  return AlmaTheme.statusOk
        case .starting: return AlmaTheme.warn
        case .stopped:  return AlmaTheme.fgMuted.opacity(0.5)
        case .failed:   return AlmaTheme.danger
        }
    }

    private var statusText: String {
        switch ctl.phase {
        case .running:
            if let up = ctl.status?.uptime_sec { return formatShortUptime(up) }
            return "已連線"
        case .starting: return "連線中…"
        case .stopped:  return "未連線"
        case .failed:   return "異常"
        }
    }

    var body: some View {
        ZStack(alignment: .bottom) {
            VStack(spacing: 10) {
                headerBar
                heroCard
                OutboundModeBar(currentMode: ctl.settings.routeMode, compact: true) { mode in
                    ctl.setRouteMode(mode)
                }
                if case .failed(let msg) = ctl.phase {
                    Text(msg)
                        .font(.system(size: 11))
                        .foregroundColor(AlmaTheme.danger)
                        .lineLimit(2)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(AlmaTheme.danger.opacity(0.10))
                        .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                }
                if ctl.phase == .running {
                    statsStrip
                }
                nodeSection
                bottomBar
            }
            .padding(13)

            if let t = ctl.toast {
                Text(t)
                    .font(.system(size: 11, weight: .medium))
                    .foregroundColor(AlmaTheme.primaryFg)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 5)
                    .background(AlmaTheme.fg.opacity(0.92))
                    .clipShape(Capsule())
                    .padding(.bottom, 10)
                    .allowsHitTesting(false)
            }
        }
        .frame(width: 318)
        .fixedSize(horizontal: false, vertical: true)
        .background(AlmaTheme.bg)
    }

    private var headerBar: some View {
        HStack(spacing: 8) {
            if let ns = cachedEmblemImage {
                Image(nsImage: ns)
                    .resizable()
                    .interpolation(.high)
                    .aspectRatio(contentMode: .fit)
                    .frame(width: 22, height: 22)
                    .clipShape(Circle())
            }
            Text("Veil22")
                .font(.system(size: 14, weight: .semibold))
                .foregroundColor(AlmaTheme.fg)

            Spacer()

            HStack(spacing: 5) {
                Circle().fill(dotColor).frame(width: 6, height: 6)
                Text(statusText)
                    .font(.system(size: 11, weight: .medium))
                    .monospacedDigit()
                    .foregroundColor(ctl.phase == .stopped ? AlmaTheme.fgMuted : AlmaTheme.fgSub)
            }

            Button(action: { ctl.onOpenMainWindow?() }) {
                Image(systemName: "macwindow")
                    .font(.system(size: 11))
                    .foregroundColor(AlmaTheme.fgSub)
                    .frame(width: 24, height: 22)
                    .background(AlmaTheme.card)
                    .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: 6, style: .continuous).stroke(AlmaTheme.border, lineWidth: 0.9))
            }
            .buttonStyle(QuietPressStyle())
            .help("開啟主視窗")
        }
    }

    private var heroCard: some View {
        HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 5) {
                    if let f = ctl.selectedProfile?.regionFlag, !f.isEmpty {
                        Text(f).font(.system(size: 13))
                    }
                    Text(ctl.selectedProfile?.name ?? "尚未匯入節點")
                        .font(.system(size: 13.5, weight: .semibold))
                        .foregroundColor(AlmaTheme.fg)
                        .lineLimit(1)
                }

                if let p = ctl.selectedProfile {
                    Text(verbatim: p.sni.isEmpty ? p.server : "\(p.server) · \(p.sni)")
                        .font(.system(size: 10.2, design: .monospaced))
                        .foregroundColor(AlmaTheme.fgMuted)
                        .lineLimit(1)
                } else {
                    Text("貼上 veil22:// 連結即可連線")
                        .font(.system(size: 11))
                        .foregroundColor(AlmaTheme.fgMuted)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            CalmPowerButton(phase: ctl.phase, size: 40) {
                if ctl.selectedProfile == nil {
                    ctl.activeTab = .proxies
                    ctl.beginAddNode()
                    ctl.onOpenMainWindow?()
                } else {
                    ctl.toggle()
                }
            }
            .padding(.trailing, -4)
        }
        .padding(.leading, 13)
        .padding(.trailing, 9)
        .padding(.vertical, 9)
        .background(AlmaTheme.card)
        .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).stroke(AlmaTheme.border, lineWidth: 1))
    }

    private var statsStrip: some View {
        let st = ctl.status
        return HStack(spacing: 10) {
            Text(verbatim: "↓ \(formatRate(st?.rx_rate_bps ?? 0))")
                .font(.system(size: 11, weight: .semibold, design: .monospaced))
                .monospacedDigit()
                .foregroundColor(AlmaTheme.fg)
            Text(verbatim: "↑ \(formatRate(st?.tx_rate_bps ?? 0))")
                .font(.system(size: 10.5, design: .monospaced))
                .monospacedDigit()
                .foregroundColor(AlmaTheme.fgMuted)
            Spacer()
            Button(action: { ctl.measurePing() }) {
                Text(ctl.pinging ? "…" : (ctl.pingMs.map { "\($0) ms" } ?? "測速"))
                    .font(.system(size: 10.2, weight: .semibold, design: .monospaced))
                    .monospacedDigit()
                    .foregroundColor(ctl.pingMs.map { delayColor($0) } ?? AlmaTheme.primary)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 2.5)
                    .background(AlmaTheme.muted)
                    .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
            }
            .buttonStyle(QuietPressStyle())
        }
        .padding(.horizontal, 11)
        .padding(.vertical, 7.5)
        .background(AlmaTheme.card)
        .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).stroke(AlmaTheme.border, lineWidth: 1))
    }

    private var nodeSection: some View {
        VStack(spacing: 5.5) {
            HStack(spacing: 8) {
                Text(verbatim: ctl.settings.profiles.isEmpty ? "節點" : "節點 (\(ctl.settings.profiles.count))")
                    .font(.system(size: 11, weight: .medium))
                    .foregroundColor(AlmaTheme.fgMuted)
                Spacer()
                Button("貼上") { ctl.pasteFromClipboard() }
                    .buttonStyle(QuietPressStyle())
                    .font(.system(size: 11, weight: .medium))
                    .foregroundColor(AlmaTheme.primary)
                Button("管理") {
                    ctl.activeTab = .proxies
                    ctl.onOpenMainWindow?()
                }
                .buttonStyle(QuietPressStyle())
                .font(.system(size: 11, weight: .medium))
                .foregroundColor(AlmaTheme.fgSub)
            }
            .padding(.horizontal, 2)

            if ctl.settings.profiles.isEmpty {
                Text("尚無節點")
                    .font(.system(size: 11.5))
                    .foregroundColor(AlmaTheme.fgMuted)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 15)
                    .background(AlmaTheme.card)
                    .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).stroke(AlmaTheme.border, lineWidth: 1))
            } else if ctl.settings.profiles.count > 4 {
                ScrollView(.vertical, showsIndicators: false) {
                    groupedNodeRows
                }
                .frame(height: 170)
                .background(AlmaTheme.card)
                .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).stroke(AlmaTheme.border, lineWidth: 1))
            } else {
                groupedNodeRows
                    .background(AlmaTheme.card)
                    .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).stroke(AlmaTheme.border, lineWidth: 1))
            }
        }
    }

    private var groupedNodeRows: some View {
        VStack(spacing: 0) {
            ForEach(Array(ctl.settings.profiles.enumerated()), id: \.element.id) { idx, prof in
                if idx > 0 {
                    Rectangle()
                        .fill(AlmaTheme.borderSoft)
                        .frame(height: 0.75)
                        .padding(.leading, 30)
                }
                let selected = (prof.id == ctl.selectedProfile?.id)
                let delay = ctl.nodeDelays[prof.id]
                HStack(spacing: 9) {
                    if selected {
                        Circle().fill(AlmaTheme.primary).frame(width: 7, height: 7)
                    } else {
                        Circle().stroke(AlmaTheme.border, lineWidth: 1.25).frame(width: 7, height: 7)
                    }
                    if !prof.regionFlag.isEmpty {
                        Text(prof.regionFlag).font(.system(size: 12))
                    }
                    VStack(alignment: .leading, spacing: 1) {
                        Text(prof.name)
                            .font(.system(size: 12, weight: selected ? .semibold : .regular))
                            .foregroundColor(selected ? AlmaTheme.fg : AlmaTheme.fgSub)
                            .lineLimit(1)
                        Text(verbatim: prof.sni.isEmpty ? prof.server : "\(prof.server) · \(prof.sni)")
                            .font(.system(size: 9.6, design: .monospaced))
                            .foregroundColor(AlmaTheme.fgMuted)
                            .lineLimit(1)
                    }
                    Spacer()
                    if let d = delay, d > 0 {
                        Text("\(d)ms")
                            .font(.system(size: 9.8, weight: .semibold, design: .monospaced))
                            .foregroundColor(delayColor(d))
                    }
                }
                .padding(.horizontal, 11)
                .padding(.vertical, 8)
                .contentShape(Rectangle())
                .onTapGesture { ctl.selectProfile(prof) }
            }
        }
    }

    private var bottomBar: some View {
        let canProxy = (ctl.phase == .running || ctl.systemProxyActive)
        return HStack(spacing: 6) {
            StatusChip(label: "系統代理", active: ctl.systemProxyActive, disabled: !canProxy) {
                ctl.setSystemProxy(!ctl.systemProxyActive)
            }

            Button(action: { ctl.copyTerminalEnv() }) {
                Image(systemName: "terminal")
                    .font(.system(size: 10.5))
                    .foregroundColor(AlmaTheme.fgSub)
                    .frame(width: 26, height: 23)
                    .background(AlmaTheme.card)
                    .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: 7, style: .continuous).stroke(AlmaTheme.border, lineWidth: 0.9))
            }
            .buttonStyle(QuietPressStyle())
            .help("複製終端機代理指令")

            Button(action: {
                ctl.activeTab = .rules
                ctl.onOpenMainWindow?()
            }) {
                Image(systemName: "arrow.triangle.branch")
                    .font(.system(size: 10.5))
                    .foregroundColor(AlmaTheme.fgSub)
                    .frame(width: 26, height: 23)
                    .background(AlmaTheme.card)
                    .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: 7, style: .continuous).stroke(AlmaTheme.border, lineWidth: 0.9))
            }
            .buttonStyle(QuietPressStyle())
            .help("分流規則")

            Spacer()

            Button("主視窗") { ctl.onOpenMainWindow?() }
                .buttonStyle(QuietPressStyle())
                .font(.system(size: 11, weight: .medium))
                .foregroundColor(AlmaTheme.primary)

            Text("·").foregroundColor(AlmaTheme.border)

            Button("結束") {
                ctl.shutdownForQuit()
                NSApplication.shared.terminate(nil)
            }
            .buttonStyle(QuietPressStyle())
            .font(.system(size: 11))
            .foregroundColor(AlmaTheme.fgMuted)
        }
    }
}

// MARK: - AppDelegate (Main Desktop Window + Menu Bar StatusItem & Popover)

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate {
    private var statusItem: NSStatusItem!
    private var popover: NSPopover!
    private var mainWindow: NSWindow?
    private let controller = VeilController()

    func applicationDidFinishLaunching(_ notification: Notification) {
        applyTheme(controller.settings.themeMode)

        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        updateMenuBarIcon(.stopped)

        if let btn = statusItem.button {
            btn.action = #selector(togglePopover)
            btn.target = self
        }

        controller.onStateChange = { [weak self] phase in
            self?.updateMenuBarIcon(phase)
        }
        controller.onOpenMainWindow = { [weak self] in
            self?.popover?.performClose(nil)
            self?.showMainWindow()
        }
        controller.onThemeChange = { [weak self] mode in
            self?.applyTheme(mode)
        }

        let pop = NSPopover()
        pop.behavior = .transient
        pop.contentViewController = NSHostingController(rootView: PopoverView(ctl: controller))
        popover = pop

        // Open main window on launch unless started with --background
        if CommandLine.arguments.contains("--background") {
            NSApp.setActivationPolicy(.accessory)
        } else {
            showMainWindow()
        }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if !flag { showMainWindow() }
        return true
    }

    func applicationWillTerminate(_ notification: Notification) {
        controller.shutdownForQuit()
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        // Hide quietly to menu bar just like Bettbox on macOS
        sender.orderOut(nil)
        NSApp.setActivationPolicy(.accessory)
        return false
    }

    private func applyTheme(_ mode: String) {
        switch mode {
        case "light": NSApp.appearance = NSAppearance(named: .aqua)
        case "dark":  NSApp.appearance = NSAppearance(named: .darkAqua)
        default:      NSApp.appearance = nil
        }
    }

    private func updateMenuBarIcon(_ phase: ConnectionPhase) {
        guard let btn = statusItem.button else { return }
        btn.image = makeMenuBarIcon(phase: phase)
        btn.contentTintColor = nil
    }

    func showMainWindow() {
        NSApp.setActivationPolicy(.regular)
        if mainWindow == nil {
            let win = NSWindow(
                contentRect: NSRect(x: 0, y: 0, width: 780, height: 520),
                styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
                backing: .buffered,
                defer: false
            )
            win.title = "Veil22"
            win.titleVisibility = .hidden
            win.titlebarAppearsTransparent = true
            win.isMovableByWindowBackground = true
            win.minSize = NSSize(width: 680, height: 490)
            win.center()
            win.delegate = self
            win.contentViewController = NSHostingController(rootView: MainWindowView(ctl: controller))
            mainWindow = win
        }
        mainWindow?.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    @objc private func togglePopover() {
        guard let btn = statusItem.button else { return }
        if popover.isShown {
            popover.performClose(nil)
        } else {
            popover.show(relativeTo: btn.bounds, of: btn, preferredEdge: .minY)
            NSApp.activate(ignoringOtherApps: true)
        }
    }
}

@main
enum Veil22Main {
    static func main() {
        let app = NSApplication.shared
        let delegate = AppDelegate()
        app.delegate = delegate
        app.run()
    }
}
