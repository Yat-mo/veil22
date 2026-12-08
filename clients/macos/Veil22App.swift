import AppKit
import Foundation
import Security
import SwiftUI

// MARK: - Alma Native Design Tokens (automatic Light / Dark via system appearance)

private enum AlmaTheme {
    private static func dynamic(light: (CGFloat, CGFloat, CGFloat), dark: (CGFloat, CGFloat, CGFloat), alpha: CGFloat = 1) -> Color {
        let ns = NSColor(name: nil) { appearance in
            let isDark = appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
            let c = isDark ? dark : light
            return NSColor(srgbRed: c.0 / 255, green: c.1 / 255, blue: c.2 / 255, alpha: alpha)
        }
        return Color(nsColor: ns)
    }

    // Exact tokens from Alma (:root light / [data-theme="dark"] One Dark)
    static let bg        = dynamic(light: (248, 250, 252), dark: (40, 44, 52))     // #F8FAFC / #282C34
    static let card      = dynamic(light: (255, 255, 255), dark: (33, 37, 43))     // #FFFFFF / #21252B
    static let muted     = dynamic(light: (241, 245, 249), dark: (59, 64, 76))     // #F1F5F9 / #3B404C
    static let secondary = dynamic(light: (232, 236, 241), dark: (62, 68, 81))     // #E8ECF1 / #3E4451
    static let border    = dynamic(light: (226, 232, 240), dark: (62, 68, 81))     // #E2E8F0 / #3E4451

    static let fg        = dynamic(light: (26, 26, 26),    dark: (220, 223, 228))  // #1A1A1A / #DCDFE4
    static let fgSub     = dynamic(light: (30, 41, 59),    dark: (180, 186, 198))  // #1E293B / #B4BAC6
    static let fgMuted   = dynamic(light: (100, 116, 139), dark: (139, 146, 164))  // #64748B / #8B92A4

    static let primary   = dynamic(light: (114, 153, 160), dark: (97, 175, 239))   // #7299A0 / #61AFEF
    static let primaryFg = dynamic(light: (248, 250, 252), dark: (12, 17, 26))     // #F8FAFC / #0C111A
    static let statusOk  = dynamic(light: (61, 158, 160),  dark: (152, 195, 121))  // #3D9EA0 / #98C379
    static let warn      = dynamic(light: (184, 137, 31),  dark: (229, 192, 123))  // #B8891F / #E5C07B
    static let danger    = dynamic(light: (196, 92, 92),   dark: (224, 108, 117))  // #C45C5C / #E06C75
}

private func loadEmblemNSImage() -> NSImage? {
    if let url = Bundle.main.url(forResource: "emblem", withExtension: "png"),
       let img = NSImage(contentsOf: url) {
        return img
    }
    let fallbacks = [
        Bundle.main.bundleURL.appendingPathComponent("Contents/Resources/emblem.png"),
        URL(fileURLWithPath: FileManager.default.currentDirectoryPath).appendingPathComponent("clients/macos/emblem.png"),
    ]
    for u in fallbacks {
        if let img = NSImage(contentsOf: u) { return img }
    }
    return nil
}

private let cachedEmblemImage: NSImage? = loadEmblemNSImage()

// MARK: - Models

struct NodeProfile: Identifiable, Codable, Equatable {
    var id: UUID = UUID()
    var name: String
    var uri: String
    var server: String
    var sni: String
    var mode: String
    var cipher: String
    var pq: Bool

    static func parse(uri raw: String, fallbackName: String? = nil) -> NodeProfile? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let comps = URLComponents(string: trimmed),
              comps.scheme == "veil22",
              let host = comps.host, !host.isEmpty,
              let user = comps.user, !user.isEmpty else {
            return nil
        }
        let port = comps.port ?? 443
        let server = "\(host):\(port)"
        let q = Dictionary(uniqueKeysWithValues: (comps.queryItems ?? []).map { ($0.name, $0.value ?? "") })
        let frag = comps.fragment?.removingPercentEncoding?.trimmingCharacters(in: .whitespacesAndNewlines)
        let title = (frag?.isEmpty == false ? frag! : nil) ?? fallbackName ?? host
        return NodeProfile(
            name: title,
            uri: trimmed,
            server: server,
            sni: q["sni"] ?? "",
            mode: (q["mode"]?.isEmpty == false ? q["mode"]! : "phantom-tls"),
            cipher: (q["cipher"]?.isEmpty == false ? q["cipher"]! : "aes-256-gcm"),
            pq: q["pq"] != "0"
        )
    }
}

struct StoredSettings: Codable {
    var profiles: [NodeProfile] = []
    var selectedID: UUID?
    var listenPort: Int = 10808
    var allowLAN: Bool = false
    var poolConnections: Int = 2
    var streamWindowMB: Int = 8
    var autoSetSystemProxy: Bool = false
}

struct EngineStatus: Decodable {
    let running: Bool
    let version: String
    let mode: String
    let listen: String
    let server: String
    let sni: String
    let cipher: String
    let pq: Bool
    let pool_connections: Int
    let stream_window_kb: Int
    let uptime_sec: Int64
    let sessions: Int
    let active_streams: Int
    let ping_ms: Int64
    let tx_bytes: UInt64
    let rx_bytes: UInt64
    let tx_rate_bps: Double
    let rx_rate_bps: Double
    let active_conns: Int64
    let total_conns: UInt64
    let logs: [String]?
}

struct PingReply: Decodable {
    let ok: Bool
    let ping_ms: Int64?
    let error: String?
}

enum ConnectionPhase: Equatable {
    case stopped
    case starting
    case running
    case failed(String)
}

// MARK: - Formatting helpers

func formatRate(_ bps: Double) -> String {
    if bps < 1024 { return String(format: "%.0f B/s", max(0, bps)) }
    if bps < 1024 * 1024 { return String(format: "%.1f KB/s", bps / 1024) }
    return String(format: "%.2f MB/s", bps / (1024 * 1024))
}

func formatUptime(_ sec: Int64) -> String {
    let s = max(0, sec)
    let h = s / 3600
    let m = (s % 3600) / 60
    let r = s % 60
    if h > 0 { return String(format: "%d:%02d:%02d", h, m, r) }
    return String(format: "%02d:%02d", m, r)
}

func randomHexToken(bytes count: Int = 24) -> String {
    var buf = [UInt8](repeating: 0, count: count)
    _ = SecRandomCopyBytes(kSecRandomDefault, count, &buf)
    return buf.map { String(format: "%02x", $0) }.joined()
}

func findFreeLoopbackPort() -> Int {
    let sock = socket(AF_INET, SOCK_STREAM, 0)
    guard sock >= 0 else { return 10819 }
    defer { close(sock) }
    var addr = sockaddr_in()
    addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = 0
    addr.sin_addr.s_addr = inet_addr("127.0.0.1")
    let bound = withUnsafePointer(to: &addr) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            bind(sock, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
    }
    guard bound == 0 else { return 10819 }
    var len = socklen_t(MemoryLayout<sockaddr_in>.size)
    _ = withUnsafeMutablePointer(to: &addr) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            getsockname(sock, $0, &len)
        }
    }
    return Int(UInt16(bigEndian: addr.sin_port))
}

func primaryLANIP() -> String? {
    var ifaddr: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return nil }
    defer { freeifaddrs(ifaddr) }
    var ptr: UnsafeMutablePointer<ifaddrs>? = first
    while let cur = ptr {
        let flags = Int32(cur.pointee.ifa_flags)
        let name = String(cString: cur.pointee.ifa_name)
        if (flags & IFF_UP) != 0, (flags & IFF_LOOPBACK) == 0,
           let sa = cur.pointee.ifa_addr, sa.pointee.sa_family == UInt8(AF_INET),
           (name == "en0" || name == "en1" || name.hasPrefix("en")) {
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            if getnameinfo(sa, socklen_t(sa.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 {
                return String(cString: host)
            }
        }
        ptr = cur.pointee.ifa_next
    }
    return nil
}

// MARK: - macOS System Proxy helper (opt-in only, restores cleanly on disconnect/quit)

enum SystemProxyHelper {
    private static func runNetworkSetup(_ args: [String]) -> (Int32, String) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/sbin/networksetup")
        p.arguments = args
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = pipe
        do {
            try p.run()
            p.waitUntilExit()
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            return (p.terminationStatus, String(data: data, encoding: .utf8) ?? "")
        } catch {
            return (-1, error.localizedDescription)
        }
    }

    static func activeServices() -> [String] {
        let (code, out) = runNetworkSetup(["-listallnetworkservices"])
        guard code == 0 else { return ["Wi-Fi"] }
        let names = out
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty && !$0.hasPrefix("An asterisk") && !$0.hasPrefix("*") }
        let preferred = names.filter {
            let l = $0.lowercased()
            return l.contains("wi-fi") || l.contains("ethernet") || l.contains("lan") || l.contains("usb")
        }
        return preferred.isEmpty ? Array(names.prefix(2)) : preferred
    }

    static func apply(enabled: Bool, port: Int, services: [String]) -> String? {
        for svc in services {
            if enabled {
                let r1 = runNetworkSetup(["-setsocksfirewallproxy", svc, "127.0.0.1", "\(port)"])
                _ = runNetworkSetup(["-setsocksfirewallproxystate", svc, "on"])
                _ = runNetworkSetup(["-setwebproxy", svc, "127.0.0.1", "\(port)"])
                _ = runNetworkSetup(["-setwebproxystate", svc, "on"])
                _ = runNetworkSetup(["-setsecurewebproxy", svc, "127.0.0.1", "\(port)"])
                _ = runNetworkSetup(["-setsecurewebproxystate", svc, "on"])
                _ = runNetworkSetup(["-setproxybypassdomains", svc, "127.0.0.1", "localhost", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "*.local"])
                if r1.0 != 0 {
                    return "設定系統代理失敗（\(svc)）"
                }
            } else {
                _ = runNetworkSetup(["-setsocksfirewallproxystate", svc, "off"])
                _ = runNetworkSetup(["-setwebproxystate", svc, "off"])
                _ = runNetworkSetup(["-setsecurewebproxystate", svc, "off"])
            }
        }
        return nil
    }
}

// MARK: - Controller (All UI state lives here — avoids SwiftUI @State macro dependency under swiftc)

@MainActor
final class VeilController: ObservableObject {
    @Published var settings: StoredSettings = StoredSettings()
    @Published var phase: ConnectionPhase = .stopped
    @Published var status: EngineStatus?
    @Published var pingMs: Int64?
    @Published var pinging: Bool = false
    @Published var systemProxyActive: Bool = false
    @Published var toast: String?
    @Published var logs: [String] = []
    @Published var showImport: Bool = false
    @Published var importName: String = ""
    @Published var importURI: String = ""
    @Published var showSettings: Bool = false
    @Published var showLogs: Bool = false
    @Published var portText: String = "10808"

    var onStateChange: ((ConnectionPhase) -> Void)?

    private var process: Process?
    private var statsPort: Int = 0
    private var statsToken: String = ""
    private var pollTimer: Timer?
    private var proxyServicesTouched: [String] = []
    private var settingsURL: URL

    init(loadDisk: Bool = true) {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
            .appendingPathComponent("Veil22", isDirectory: true)
        if loadDisk {
            try? FileManager.default.createDirectory(at: base, withIntermediateDirectories: true)
        }
        settingsURL = base.appendingPathComponent("settings.json")
        if loadDisk {
            loadSettings()
        }
        portText = "\(settings.listenPort)"
    }

    var selectedProfile: NodeProfile? {
        if let id = settings.selectedID, let found = settings.profiles.first(where: { $0.id == id }) {
            return found
        }
        return settings.profiles.first
    }

    var listenAddress: String {
        let host = settings.allowLAN ? "0.0.0.0" : "127.0.0.1"
        return "\(host):\(settings.listenPort)"
    }

    func loadSettings() {
        guard let data = try? Data(contentsOf: settingsURL),
              let decoded = try? JSONDecoder().decode(StoredSettings.self, from: data) else {
            return
        }
        settings = decoded
    }

    func saveSettings() {
        guard let data = try? JSONEncoder().encode(settings) else { return }
        try? data.write(to: settingsURL, options: .atomic)
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: settingsURL.path)
    }

    func showToast(_ msg: String) {
        toast = msg
        Task {
            try? await Task.sleep(nanoseconds: 2_200_000_000)
            if toast == msg { toast = nil }
        }
    }

    func importURI(_ raw: String, customName: String? = nil) -> Bool {
        guard var prof = NodeProfile.parse(uri: raw, fallbackName: customName) else {
            showToast("無效的 veil22:// 連結")
            return false
        }
        if let custom = customName?.trimmingCharacters(in: .whitespacesAndNewlines), !custom.isEmpty {
            prof.name = custom
        }
        settings.profiles.append(prof)
        settings.selectedID = prof.id
        saveSettings()
        showToast("已新增：\(prof.name)")
        return true
    }

    func deleteProfile(_ prof: NodeProfile) {
        let wasRunningThis = (phase == .running || phase == .starting) && settings.selectedID == prof.id
        settings.profiles.removeAll { $0.id == prof.id }
        if settings.selectedID == prof.id {
            settings.selectedID = settings.profiles.first?.id
        }
        saveSettings()
        if wasRunningThis { stop() }
    }

    func selectProfile(_ prof: NodeProfile) {
        guard settings.selectedID != prof.id else { return }
        settings.selectedID = prof.id
        saveSettings()
        if phase == .running { restart() }
    }

    private func engineURL() -> URL? {
        if let res = Bundle.main.resourceURL?.appendingPathComponent("veil22"),
           FileManager.default.isExecutableFile(atPath: res.path) {
            return res
        }
        let siblings = [
            Bundle.main.bundleURL.deletingLastPathComponent().appendingPathComponent("veil22"),
            URL(fileURLWithPath: "/usr/local/bin/veil22"),
        ]
        return siblings.first { FileManager.default.isExecutableFile(atPath: $0.path) }
    }

    func toggle() {
        switch phase {
        case .running, .starting: stop()
        case .stopped, .failed: start()
        }
    }

    func restart() {
        stop()
        Task {
            try? await Task.sleep(nanoseconds: 200_000_000)
            start()
        }
    }

    func start() {
        guard let prof = selectedProfile else {
            phase = .failed("請先匯入一個 veil22:// 節點")
            onStateChange?(phase)
            return
        }
        guard let bin = engineURL() else {
            phase = .failed("找不到內嵌 veil22 引擎")
            onStateChange?(phase)
            return
        }

        stopProcessOnly()
        saveSettings()

        let sPort = findFreeLoopbackPort()
        let token = randomHexToken()
        statsPort = sPort
        statsToken = token
        pingMs = nil
        status = nil
        logs = ["正在啟動 \(prof.name) (\(prof.server))..."]
        phase = .starting
        onStateChange?(phase)

        let p = Process()
        p.executableURL = bin
        p.arguments = [
            "client",
            "-uri", prof.uri,
            "-l", listenAddress,
            "-conns", "\(max(1, min(16, settings.poolConnections)))",
            "-win-kb", "\(max(512, settings.streamWindowMB * 1024))",
            "-stats", "127.0.0.1:\(sPort)",
            "-token", token,
        ]

        let errPipe = Pipe()
        p.standardError = errPipe
        p.standardOutput = errPipe

        errPipe.fileHandleForReading.readabilityHandler = { [weak self] fh in
            let data = fh.availableData
            guard !data.isEmpty, let str = String(data: data, encoding: .utf8) else { return }
            let lines = str.components(separatedBy: .newlines).filter { !$0.trimmingCharacters(in: .whitespaces).isEmpty }
            Task { @MainActor [weak self] in
                guard let self else { return }
                for line in lines {
                    if line.contains("veil22://") { continue }
                    self.logs.append(line)
                    if self.logs.count > 100 { self.logs.removeFirst(self.logs.count - 100) }
                }
            }
        }

        p.terminationHandler = { [weak self] proc in
            errPipe.fileHandleForReading.readabilityHandler = nil
            Task { @MainActor [weak self] in
                guard let self, self.process === proc else { return }
                self.process = nil
                self.pollTimer?.invalidate()
                self.pollTimer = nil
                if self.systemProxyActive {
                    self.setSystemProxy(false, silent: true)
                }
                if proc.terminationStatus != 0 && self.phase != .stopped {
                    self.phase = .failed(self.logs.last ?? "exit \(proc.terminationStatus)")
                } else {
                    self.phase = .stopped
                }
                self.status = nil
                self.onStateChange?(self.phase)
            }
        }

        do {
            try p.run()
            process = p
            startPolling()
            if settings.autoSetSystemProxy {
                setSystemProxy(true, silent: true)
            }
        } catch {
            phase = .failed("啟動失敗：\(error.localizedDescription)")
            onStateChange?(phase)
        }
    }

    func stop() {
        if systemProxyActive {
            setSystemProxy(false, silent: true)
        }
        phase = .stopped
        stopProcessOnly()
        status = nil
        pingMs = nil
        onStateChange?(.stopped)
    }

    func shutdownForQuit() {
        if systemProxyActive {
            _ = SystemProxyHelper.apply(enabled: false, port: settings.listenPort, services: proxyServicesTouched)
            systemProxyActive = false
        }
        stopProcessOnly()
    }

    private func stopProcessOnly() {
        pollTimer?.invalidate()
        pollTimer = nil
        guard let p = process else { return }
        process = nil
        if p.isRunning {
            p.terminate()
            DispatchQueue.global().asyncAfter(deadline: .now() + 1.0) {
                if p.isRunning { kill(p.processIdentifier, SIGKILL) }
            }
        }
    }

    func setSystemProxy(_ enable: Bool, silent: Bool = false) {
        let svcs = enable ? SystemProxyHelper.activeServices() : (proxyServicesTouched.isEmpty ? SystemProxyHelper.activeServices() : proxyServicesTouched)
        if let err = SystemProxyHelper.apply(enabled: enable, port: settings.listenPort, services: svcs) {
            if !silent { showToast(err) }
            return
        }
        systemProxyActive = enable
        if enable {
            proxyServicesTouched = svcs
            if !silent { showToast("已開啟系統代理") }
        } else {
            proxyServicesTouched = []
            if !silent { showToast("已關閉系統代理") }
        }
    }

    private func startPolling() {
        pollTimer?.invalidate()
        let t = Timer(timeInterval: 1.0, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                await self?.fetchStatus()
            }
        }
        RunLoop.main.add(t, forMode: .common)
        pollTimer = t
        Task {
            try? await Task.sleep(nanoseconds: 220_000_000)
            await fetchStatus()
        }
    }

    private func fetchStatus() async {
        guard process != nil, statsPort > 0,
              let url = URL(string: "http://127.0.0.1:\(statsPort)/status?logs=1") else { return }
        var req = URLRequest(url: url, timeoutInterval: 1.5)
        req.setValue("Bearer \(statsToken)", forHTTPHeaderField: "Authorization")
        do {
            let (data, resp) = try await URLSession.shared.data(for: req)
            guard (resp as? HTTPURLResponse)?.statusCode == 200 else { return }
            let st = try JSONDecoder().decode(EngineStatus.self, from: data)
            status = st
            if st.ping_ms > 0 { pingMs = st.ping_ms }
            if let l = st.logs, !l.isEmpty { logs = l }
            if phase == .starting {
                phase = .running
                onStateChange?(.running)
            }
        } catch {
            // Engine still booting.
        }
    }

    func measurePing() {
        guard process != nil, statsPort > 0, !pinging,
              let url = URL(string: "http://127.0.0.1:\(statsPort)/ping") else { return }
        pinging = true
        Task {
            defer { pinging = false }
            var req = URLRequest(url: url, timeoutInterval: 8.0)
            req.httpMethod = "POST"
            req.setValue("Bearer \(statsToken)", forHTTPHeaderField: "Authorization")
            do {
                let (data, _) = try await URLSession.shared.data(for: req)
                let rep = try JSONDecoder().decode(PingReply.self, from: data)
                if rep.ok, let ms = rep.ping_ms {
                    pingMs = ms
                } else {
                    showToast("測速失敗")
                }
            } catch {
                showToast("測速逾時")
            }
        }
    }

    func copyTerminalEnv() {
        let p = settings.listenPort
        let cmd = "export https_proxy=http://127.0.0.1:\(p) http_proxy=http://127.0.0.1:\(p) all_proxy=socks5h://127.0.0.1:\(p)"
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(cmd, forType: .string)
        showToast("已複製終端機指令")
    }

    func copyEndpoint() {
        let host = settings.allowLAN ? (primaryLANIP() ?? "127.0.0.1") : "127.0.0.1"
        let ep = "socks5://\(host):\(settings.listenPort)"
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(ep, forType: .string)
        showToast("已複製 \(ep)")
    }

    func copyLogs() {
        let text = logs.suffix(60).joined(separator: "\n")
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        showToast("已複製日誌")
    }
}

// MARK: - Clean Menu Bar Icon (broken circle + tilted 4-point star motif in Alma palette)

func makeMenuBarIcon(phase: ConnectionPhase) -> NSImage {
    let sz = NSSize(width: 18, height: 18)
    let img = NSImage(size: sz, flipped: true) { rect in
        guard let cg = NSGraphicsContext.current?.cgContext else { return false }
        let cx = rect.midX
        let cy = rect.midY

        let color: NSColor
        switch phase {
        case .stopped:  color = NSColor.black
        case .running:  color = NSColor(srgbRed: 61/255, green: 158/255, blue: 160/255, alpha: 1) // Alma teal #3D9EA0
        case .starting: color = NSColor(srgbRed: 212/255, green: 168/255, blue: 67/255, alpha: 1) // Alma amber #D4A843
        case .failed:   color = NSColor(srgbRed: 196/255, green: 92/255, blue: 92/255, alpha: 1)  // Alma coral #C45C5C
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

// MARK: - Subtle Press Style & Calm Power Toggle

private struct QuietPressStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .opacity(configuration.isPressed ? 0.68 : 1.0)
            .scaleEffect(configuration.isPressed ? 0.97 : 1.0)
            .animation(.easeOut(duration: 0.10), value: configuration.isPressed)
    }
}

private struct CalmPowerButton: View {
    let phase: ConnectionPhase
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
                            .frame(width: 50, height: 50)
                            .rotationEffect(.degrees(deg))
                    }
                } else if isConnected {
                    Circle()
                        .fill(AlmaTheme.primary.opacity(0.16))
                        .frame(width: 52, height: 52)
                }

                Circle()
                    .fill(isConnected ? AlmaTheme.primary : AlmaTheme.muted)
                    .frame(width: 42, height: 42)
                    .overlay(
                        Circle().stroke(
                            isConnected ? .clear : (isFailed ? AlmaTheme.danger : AlmaTheme.border),
                            lineWidth: 1
                        )
                    )

                Image(systemName: "power")
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundColor(
                        isConnected ? AlmaTheme.primaryFg
                        : (isStarting ? AlmaTheme.warn : (isFailed ? AlmaTheme.danger : AlmaTheme.fgSub))
                    )
            }
            .frame(width: 52, height: 52)
            .contentShape(Circle())
        }
        .buttonStyle(QuietPressStyle())
        .help(isConnected ? "斷開連線" : (isStarting ? "取消連線" : "立即連線"))
    }
}

// MARK: - Minimal Alma-Style Popover View

struct PopoverView: View {
    @ObservedObject var ctl: VeilController

    private var dotColor: Color {
        switch ctl.phase {
        case .running:  return AlmaTheme.statusOk
        case .starting: return AlmaTheme.warn
        case .stopped:  return AlmaTheme.fgMuted.opacity(0.55)
        case .failed:   return AlmaTheme.danger
        }
    }

    private var statusText: String {
        switch ctl.phase {
        case .running:
            if let up = ctl.status?.uptime_sec { return formatUptime(up) }
            return "已連線"
        case .starting: return "連線中…"
        case .stopped:  return "未連線"
        case .failed:   return "異常"
        }
    }

    var body: some View {
        ZStack(alignment: .bottom) {
            VStack(spacing: 12) {
                headerBar
                heroCard
                if case .failed(let msg) = ctl.phase {
                    Text(msg)
                        .font(.system(size: 11))
                        .foregroundColor(AlmaTheme.danger)
                        .lineLimit(2)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 7)
                        .background(AlmaTheme.danger.opacity(0.10))
                        .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                }
                if ctl.phase == .running {
                    statsStrip
                }
                nodeSection
                if ctl.showImport { importCard }
                if ctl.showSettings { settingsCard }
                bottomBar
            }
            .padding(14)

            if let t = ctl.toast {
                Text(t)
                    .font(.system(size: 11, weight: .medium))
                    .foregroundColor(AlmaTheme.primaryFg)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 5)
                    .background(AlmaTheme.fg.opacity(0.9))
                    .clipShape(Capsule())
                    .padding(.bottom, 10)
                    .allowsHitTesting(false)
            }
        }
        .frame(width: 312)
        .fixedSize(horizontal: false, vertical: true)
        .background(AlmaTheme.bg)
        .onAppear { ctl.portText = "\(ctl.settings.listenPort)" }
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
                Circle()
                    .fill(dotColor)
                    .frame(width: 6, height: 6)
                Text(statusText)
                    .font(.system(size: 11, weight: .medium))
                    .monospacedDigit()
                    .foregroundColor(ctl.phase == .stopped ? AlmaTheme.fgMuted : AlmaTheme.fgSub)
            }
        }
    }

    private var heroCard: some View {
        HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 3) {
                Text(ctl.selectedProfile?.name ?? "尚未匯入節點")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundColor(AlmaTheme.fg)
                    .lineLimit(1)

                if let p = ctl.selectedProfile {
                    Text(verbatim: p.sni.isEmpty ? p.server : "\(p.server) · \(p.sni)")
                        .font(.system(size: 10.5, design: .monospaced))
                        .foregroundColor(AlmaTheme.fgMuted)
                        .lineLimit(1)
                } else {
                    Text("貼上 veil22:// 連結即可連線")
                        .font(.system(size: 11))
                        .foregroundColor(AlmaTheme.fgMuted)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            CalmPowerButton(phase: ctl.phase) {
                ctl.toggle()
            }
            .padding(.trailing, -4)
        }
        .padding(.leading, 14)
        .padding(.trailing, 10)
        .padding(.vertical, 10)
        .background(AlmaTheme.card)
        .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .stroke(AlmaTheme.border, lineWidth: 1)
        )
    }

    private var statsStrip: some View {
        let st = ctl.status
        return HStack(spacing: 10) {
            Text(verbatim: "↓ \(formatRate(st?.rx_rate_bps ?? 0))")
                .font(.system(size: 11, weight: .medium, design: .monospaced))
                .monospacedDigit()
                .foregroundColor(AlmaTheme.fg)
            Text(verbatim: "↑ \(formatRate(st?.tx_rate_bps ?? 0))")
                .font(.system(size: 11, design: .monospaced))
                .monospacedDigit()
                .foregroundColor(AlmaTheme.fgMuted)
            Spacer()
            Button(action: { ctl.measurePing() }) {
                Text(ctl.pinging ? "…" : (ctl.pingMs.map { "\($0) ms" } ?? "測速"))
                    .font(.system(size: 10.5, weight: .medium, design: .monospaced))
                    .monospacedDigit()
                    .foregroundColor(ctl.pingMs != nil ? AlmaTheme.statusOk : AlmaTheme.primary)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 2.5)
                    .background(AlmaTheme.muted)
                    .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
            }
            .buttonStyle(QuietPressStyle())
            .help("測試隧道延遲")
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .background(AlmaTheme.card)
        .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .stroke(AlmaTheme.border, lineWidth: 1)
        )
    }

    private var nodeSection: some View {
        VStack(spacing: 6) {
            HStack(spacing: 8) {
                Text(verbatim: ctl.settings.profiles.isEmpty ? "節點" : "節點 (\(ctl.settings.profiles.count))")
                    .font(.system(size: 11, weight: .medium))
                    .foregroundColor(AlmaTheme.fgMuted)
                Spacer()
                Button("貼上") { pasteFromClipboard() }
                    .buttonStyle(QuietPressStyle())
                    .font(.system(size: 11, weight: .medium))
                    .foregroundColor(AlmaTheme.primary)
                Button(ctl.showImport ? "收起" : "+ 新增") {
                    withAnimation(.easeInOut(duration: 0.14)) { ctl.showImport.toggle() }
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
                    .padding(.vertical, 16)
                    .background(AlmaTheme.card)
                    .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).stroke(AlmaTheme.border, lineWidth: 1))
            } else if ctl.settings.profiles.count > 4 {
                ScrollView(.vertical, showsIndicators: false) {
                    groupedNodeRows
                }
                .frame(height: 176)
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
                        .fill(AlmaTheme.border)
                        .frame(height: 0.75)
                        .padding(.leading, 32)
                }
                let selected = prof.id == ctl.selectedProfile?.id
                HStack(spacing: 10) {
                    if selected {
                        Circle()
                            .fill(AlmaTheme.primary)
                            .frame(width: 7.5, height: 7.5)
                    } else {
                        Circle()
                            .stroke(AlmaTheme.border, lineWidth: 1.25)
                            .frame(width: 7.5, height: 7.5)
                    }

                    VStack(alignment: .leading, spacing: 1) {
                        Text(prof.name)
                            .font(.system(size: 12, weight: selected ? .semibold : .regular))
                            .foregroundColor(selected ? AlmaTheme.fg : AlmaTheme.fgSub)
                            .lineLimit(1)
                        Text(verbatim: prof.sni.isEmpty ? prof.server : "\(prof.server) · \(prof.sni)")
                            .font(.system(size: 9.8, design: .monospaced))
                            .foregroundColor(AlmaTheme.fgMuted)
                            .lineLimit(1)
                    }
                    Spacer()
                    Button(action: { ctl.deleteProfile(prof) }) {
                        Image(systemName: "xmark")
                            .font(.system(size: 9, weight: .medium))
                            .foregroundColor(AlmaTheme.fgMuted.opacity(0.7))
                            .frame(width: 20, height: 20)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .help("刪除節點")
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 8.5)
                .contentShape(Rectangle())
                .onTapGesture { ctl.selectProfile(prof) }
            }
        }
    }

    private func pasteFromClipboard() {
        if let str = NSPasteboard.general.string(forType: .string), str.contains("veil22://") {
            _ = ctl.importURI(str)
        } else {
            ctl.showImport = true
            ctl.showToast("剪貼簿冇 veil22:// 連結")
        }
    }

    private var importCard: some View {
        VStack(spacing: 7) {
            TextField("名稱（可留空）", text: $ctl.importName)
                .textFieldStyle(.plain)
                .font(.system(size: 11.5))
                .foregroundColor(AlmaTheme.fg)
                .padding(.horizontal, 9)
                .padding(.vertical, 6)
                .background(AlmaTheme.muted)
                .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))

            TextField("veil22://...", text: $ctl.importURI)
                .textFieldStyle(.plain)
                .font(.system(size: 10.5, design: .monospaced))
                .foregroundColor(AlmaTheme.fg)
                .padding(.horizontal, 9)
                .padding(.vertical, 6)
                .background(AlmaTheme.muted)
                .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))

            HStack(spacing: 8) {
                Spacer()
                Button("取消") {
                    ctl.importName = ""
                    ctl.importURI = ""
                    ctl.showImport = false
                }
                .buttonStyle(QuietPressStyle())
                .font(.system(size: 11))
                .foregroundColor(AlmaTheme.fgMuted)

                Button("儲存") {
                    if ctl.importURI(ctl.importURI, customName: ctl.importName) {
                        ctl.importName = ""
                        ctl.importURI = ""
                        ctl.showImport = false
                    }
                }
                .buttonStyle(QuietPressStyle())
                .font(.system(size: 11, weight: .medium))
                .foregroundColor(AlmaTheme.primaryFg)
                .padding(.horizontal, 11)
                .padding(.vertical, 4)
                .background(AlmaTheme.primary)
                .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
            }
        }
        .padding(10)
        .background(AlmaTheme.card)
        .clipShape(RoundedRectangle(cornerRadius: 11, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 11, style: .continuous).stroke(AlmaTheme.border, lineWidth: 1))
    }

    private func choiceRow(_ title: String, options: [Int], suffix: String, current: Int, onPick: @escaping (Int) -> Void) -> some View {
        HStack {
            Text(title)
                .font(.system(size: 11))
                .foregroundColor(AlmaTheme.fgSub)
            Spacer()
            HStack(spacing: 4) {
                ForEach(options, id: \.self) { val in
                    let active = (val == current)
                    Button(action: { onPick(val) }) {
                        Text(verbatim: "\(val)\(suffix)")
                            .font(.system(size: 10, weight: .medium, design: .monospaced))
                            .foregroundColor(active ? AlmaTheme.primaryFg : AlmaTheme.fgMuted)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3.5)
                            .background(active ? AlmaTheme.primary : AlmaTheme.muted)
                            .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
                    }
                    .buttonStyle(QuietPressStyle())
                }
            }
        }
    }

    private var settingsCard: some View {
        let hostDisp = ctl.settings.allowLAN ? (primaryLANIP() ?? "0.0.0.0") : "127.0.0.1"
        return VStack(alignment: .leading, spacing: 8) {
            Button(action: { ctl.copyEndpoint() }) {
                HStack {
                    Text(verbatim: "SOCKS / HTTP  \(hostDisp):\(ctl.settings.listenPort)")
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundColor(AlmaTheme.fgMuted)
                    Spacer()
                    Image(systemName: "doc.on.doc")
                        .font(.system(size: 9))
                        .foregroundColor(AlmaTheme.fgMuted)
                }
                .padding(.horizontal, 9)
                .padding(.vertical, 6)
                .background(AlmaTheme.muted)
                .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
            }
            .buttonStyle(QuietPressStyle())

            HStack {
                Text("本地埠號")
                    .font(.system(size: 11))
                    .foregroundColor(AlmaTheme.fgSub)
                Spacer()
                TextField("10808", text: $ctl.portText)
                    .textFieldStyle(.plain)
                    .multilineTextAlignment(.trailing)
                    .font(.system(size: 11, weight: .medium, design: .monospaced))
                    .foregroundColor(AlmaTheme.fg)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3.5)
                    .frame(width: 68)
                    .background(AlmaTheme.muted)
                    .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
                    .onChange(of: ctl.portText) { v in
                        if let n = Int(v), n >= 1024 && n <= 65535 {
                            ctl.settings.listenPort = n
                            ctl.saveSettings()
                        }
                    }
            }

            choiceRow("並發連線", options: [1, 2, 4, 8], suffix: "", current: ctl.settings.poolConnections) { v in
                ctl.settings.poolConnections = v
                ctl.saveSettings()
            }

            choiceRow("單流窗口", options: [4, 8, 16], suffix: "M", current: ctl.settings.streamWindowMB) { v in
                ctl.settings.streamWindowMB = v
                ctl.saveSettings()
            }

            HStack {
                Text("允許區域網 (LAN)")
                    .font(.system(size: 11))
                    .foregroundColor(AlmaTheme.fgSub)
                Spacer()
                Toggle("", isOn: Binding(
                    get: { ctl.settings.allowLAN },
                    set: { ctl.settings.allowLAN = $0; ctl.saveSettings() }
                ))
                .labelsHidden()
                .toggleStyle(.switch)
                .tint(AlmaTheme.primary)
                .controlSize(.mini)
            }

            Rectangle().fill(AlmaTheme.border).frame(height: 0.75)

            HStack {
                Button(ctl.showLogs ? "隱藏日誌" : "查看日誌") {
                    withAnimation(.easeInOut(duration: 0.14)) { ctl.showLogs.toggle() }
                }
                .buttonStyle(QuietPressStyle())
                .font(.system(size: 10.5, weight: .medium))
                .foregroundColor(AlmaTheme.fgMuted)

                if ctl.showLogs {
                    Spacer()
                    Button("複製") { ctl.copyLogs() }
                        .buttonStyle(QuietPressStyle())
                        .font(.system(size: 10.5))
                        .foregroundColor(AlmaTheme.primary)
                }

                if ctl.phase == .running && !ctl.showLogs {
                    Spacer()
                    Button("套用並重啟") { ctl.restart() }
                        .buttonStyle(QuietPressStyle())
                        .font(.system(size: 10.5, weight: .medium))
                        .foregroundColor(AlmaTheme.primary)
                }
            }

            if ctl.showLogs {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 2) {
                        ForEach(Array((ctl.logs.isEmpty ? ["（暫無日誌）"] : Array(ctl.logs.suffix(30))).enumerated()), id: \.offset) { _, line in
                            Text(line)
                                .font(.system(size: 9.2, design: .monospaced))
                                .foregroundColor(AlmaTheme.fgMuted)
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    }
                    .padding(7)
                }
                .frame(height: 88)
                .background(AlmaTheme.muted)
                .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
            }
        }
        .padding(11)
        .background(AlmaTheme.card)
        .clipShape(RoundedRectangle(cornerRadius: 11, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 11, style: .continuous).stroke(AlmaTheme.border, lineWidth: 1))
    }

    private var bottomBar: some View {
        let canProxy = (ctl.phase == .running || ctl.systemProxyActive)
        return HStack(spacing: 6) {
            Button(action: { ctl.setSystemProxy(!ctl.systemProxyActive) }) {
                HStack(spacing: 5) {
                    Circle()
                        .fill(ctl.systemProxyActive ? AlmaTheme.statusOk : AlmaTheme.fgMuted.opacity(0.45))
                        .frame(width: 5.5, height: 5.5)
                    Text("系統代理")
                        .font(.system(size: 11, weight: .medium))
                }
                .foregroundColor(ctl.systemProxyActive ? AlmaTheme.fg : AlmaTheme.fgSub)
                .padding(.horizontal, 9)
                .padding(.vertical, 5.5)
                .background(ctl.systemProxyActive ? AlmaTheme.primary.opacity(0.18) : AlmaTheme.card)
                .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).stroke(AlmaTheme.border, lineWidth: 1))
            }
            .buttonStyle(QuietPressStyle())
            .disabled(!canProxy)
            .opacity(canProxy ? 1.0 : 0.5)

            Button(action: { ctl.copyTerminalEnv() }) {
                Image(systemName: "terminal")
                    .font(.system(size: 10.5))
                    .foregroundColor(AlmaTheme.fgSub)
                    .frame(width: 28, height: 25)
                    .background(AlmaTheme.card)
                    .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).stroke(AlmaTheme.border, lineWidth: 1))
            }
            .buttonStyle(QuietPressStyle())
            .help("複製終端機代理指令")

            Button(action: { withAnimation(.easeInOut(duration: 0.14)) { ctl.showSettings.toggle() } }) {
                Image(systemName: "gearshape")
                    .font(.system(size: 11))
                    .foregroundColor(ctl.showSettings ? AlmaTheme.primary : AlmaTheme.fgSub)
                    .frame(width: 28, height: 25)
                    .background(ctl.showSettings ? AlmaTheme.muted : AlmaTheme.card)
                    .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).stroke(AlmaTheme.border, lineWidth: 1))
            }
            .buttonStyle(QuietPressStyle())
            .help("設定與日誌")

            Spacer()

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

// MARK: - AppDelegate (Menu Bar StatusItem + Popover)

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    private var statusItem: NSStatusItem!
    private var popover: NSPopover!
    private let controller = VeilController()

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)

        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        updateMenuBarIcon(.stopped)

        if let btn = statusItem.button {
            btn.action = #selector(togglePopover)
            btn.target = self
        }

        controller.onStateChange = { [weak self] phase in
            self?.updateMenuBarIcon(phase)
        }

        let pop = NSPopover()
        pop.behavior = .transient
        // nil appearance = follow macOS Light / Dark automatically, just like Alma
        pop.contentViewController = NSHostingController(rootView: PopoverView(ctl: controller))
        popover = pop
    }

    func applicationWillTerminate(_ notification: Notification) {
        controller.shutdownForQuit()
    }

    private func updateMenuBarIcon(_ phase: ConnectionPhase) {
        guard let btn = statusItem.button else { return }
        btn.image = makeMenuBarIcon(phase: phase)
        btn.contentTintColor = nil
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
