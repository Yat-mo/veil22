import AppKit
import SwiftUI

// MARK: - Quick Menu Bar Popover

struct PopoverView: View {
    @ObservedObject var ctl: VeilController

    private var statusText: String {
        switch ctl.phase {
        case .running:  return ctl.status.map { formatShortUptime($0.uptime_sec) } ?? "已連線"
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
                OutboundModeBar(currentMode: ctl.settings.routeMode, compact: true) { ctl.setRouteMode($0) }
                if case .failed(let msg) = ctl.phase {
                    ErrorBanner(message: msg, compact: true)
                }
                if ctl.phase == .running {
                    statsStrip
                }
                nodeSection
                bottomBar
            }
            .padding(13)

            if let t = ctl.toast {
                ToastPill(text: t, compact: true)
            }
        }
        .frame(width: 318)
        .fixedSize(horizontal: false, vertical: true)
        .background(AlmaTheme.bg)
    }

    private var headerBar: some View {
        HStack(spacing: 8) {
            EmblemBadge(size: 22, bordered: true)
            Text("Veil22")
                .font(.system(size: 14, weight: .semibold))
                .foregroundColor(AlmaTheme.fg)
            Spacer()
            HStack(spacing: 5) {
                PhaseDot(phase: ctl.phase, size: 6)
                Text(statusText)
                    .font(.system(size: 11, weight: .medium))
                    .monospacedDigit()
                    .foregroundColor(ctl.phase == .stopped ? AlmaTheme.fgMuted : AlmaTheme.fgSub)
            }
            miniIconBtn("macwindow", w: 24, h: 22, r: 6, help: "開啟主視窗") { ctl.onOpenMainWindow?() }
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
        .almaSurface(radius: 12)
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
                    .almaSurface(fill: AlmaTheme.muted, radius: 6, stroke: nil)
            }
            .buttonStyle(QuietPressStyle())
        }
        .padding(.horizontal, 11)
        .padding(.vertical, 7.5)
        .almaSurface(radius: 10)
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

            Group {
                if ctl.settings.profiles.isEmpty {
                    Text("尚無節點")
                        .font(.system(size: 11.5))
                        .foregroundColor(AlmaTheme.fgMuted)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 15)
                } else if ctl.settings.profiles.count > 4 {
                    ScrollView(.vertical, showsIndicators: false) { groupedNodeRows }
                        .frame(height: 170)
                } else {
                    groupedNodeRows
                }
            }
            .almaSurface(radius: 12)
        }
    }

    private var groupedNodeRows: some View {
        VStack(spacing: 0) {
            ForEach(Array(ctl.settings.profiles.enumerated()), id: \.element.id) { idx, prof in
                if idx > 0 {
                    Rectangle().fill(AlmaTheme.borderSoft).frame(height: 0.75).padding(.leading, 30)
                }
                let selected = (prof.id == ctl.selectedProfile?.id)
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
                    if let d = ctl.nodeDelays[prof.id], d > 0 {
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
            miniIconBtn("terminal", w: 26, h: 23, r: 7, help: "複製終端機代理指令") { ctl.copyTerminalEnv() }
            miniIconBtn("arrow.triangle.branch", w: 26, h: 23, r: 7, help: "分流規則") {
                ctl.activeTab = .rules
                ctl.onOpenMainWindow?()
            }
            Spacer()
            Button("主視窗") { ctl.onOpenMainWindow?() }
                .buttonStyle(QuietPressStyle())
                .font(.system(size: 11, weight: .medium))
                .foregroundColor(AlmaTheme.primary)
            Text("·").foregroundColor(AlmaTheme.border)
            Button("結束") { NSApplication.shared.terminate(nil) }
                .buttonStyle(QuietPressStyle())
                .font(.system(size: 11))
                .foregroundColor(AlmaTheme.fgMuted)
        }
    }

    private func miniIconBtn(_ icon: String, w: CGFloat, h: CGFloat, r: CGFloat, help: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Image(systemName: icon)
                .font(.system(size: 10.5))
                .foregroundColor(AlmaTheme.fgSub)
                .frame(width: w, height: h)
                .almaSurface(radius: r, lineWidth: 0.9)
        }
        .buttonStyle(QuietPressStyle())
        .help(help)
    }
}

// MARK: - AppDelegate

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate, NSPopoverDelegate {
    private var statusItem: NSStatusItem!
    private var popover: NSPopover!
    private var mainWindow: NSWindow?
    private let controller = VeilController()

    func applicationDidFinishLaunching(_ notification: Notification) {
        installMainMenu()
        applyTheme(controller.settings.themeMode)

        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        updateMenuBarIcon(.stopped)
        if let btn = statusItem.button {
            btn.action = #selector(togglePopover)
            btn.target = self
        }

        controller.onStateChange = { [weak self] in self?.updateMenuBarIcon($0) }
        controller.onOpenMainWindow = { [weak self] in
            self?.popover?.performClose(nil)
            self?.showMainWindow()
        }
        controller.onThemeChange = { [weak self] in self?.applyTheme($0) }

        let pop = NSPopover()
        pop.behavior = .transient
        pop.delegate = self
        pop.contentViewController = NSHostingController(rootView: PopoverView(ctl: controller))
        popover = pop

        if CommandLine.arguments.contains("--background") {
            NSApp.setActivationPolicy(.accessory)
            syncVisibility()
        } else {
            showMainWindow()
        }
    }

    /// Standard macOS menu bar so Cmd+C/V/X/A/Z/W/Q work in standalone swiftc-built binary.
    private func installMainMenu() {
        let main = NSMenu()
        let appItem = NSMenuItem()
        let appMenu = NSMenu(title: "Veil22")
        appMenu.addItem(withTitle: "隱藏 Veil22", action: #selector(NSApplication.hide(_:)), keyEquivalent: "h")
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "結束 Veil22", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        appItem.submenu = appMenu
        main.addItem(appItem)

        let editItem = NSMenuItem()
        let editMenu = NSMenu(title: "編輯")
        editMenu.addItem(withTitle: "還原", action: Selector(("undo:")), keyEquivalent: "z")
        editMenu.addItem(withTitle: "重做", action: Selector(("redo:")), keyEquivalent: "Z")
        editMenu.addItem(.separator())
        editMenu.addItem(withTitle: "剪下", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        editMenu.addItem(withTitle: "複製", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(withTitle: "貼上", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        editMenu.addItem(withTitle: "全選", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editItem.submenu = editMenu
        main.addItem(editItem)

        let winItem = NSMenuItem()
        let winMenu = NSMenu(title: "視窗")
        winMenu.addItem(withTitle: "關閉視窗", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        winMenu.addItem(withTitle: "最小化", action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        winItem.submenu = winMenu
        main.addItem(winItem)

        NSApp.mainMenu = main
    }

    private func syncVisibility() {
        let winVisible = mainWindow.map { $0.isVisible && !$0.isMiniaturized } ?? false
        controller.setUIVisible(winVisible || (popover?.isShown ?? false))
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if !flag { showMainWindow() }
        return true
    }

    func applicationWillTerminate(_ notification: Notification) {
        controller.shutdownForQuit()
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        sender.orderOut(nil)
        NSApp.setActivationPolicy(.accessory)
        syncVisibility()
        return false
    }

    func windowDidMiniaturize(_ notification: Notification) { syncVisibility() }
    func windowDidDeminiaturize(_ notification: Notification) { syncVisibility() }
    func popoverDidShow(_ notification: Notification) { syncVisibility() }
    func popoverDidClose(_ notification: Notification) { syncVisibility() }

    private func applyTheme(_ mode: String) {
        NSApp.appearance = mode == "light" ? NSAppearance(named: .aqua)
            : (mode == "dark" ? NSAppearance(named: .darkAqua) : nil)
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
        syncVisibility()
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
        withExtendedLifetime(delegate) {
            app.run()
        }
    }
}
