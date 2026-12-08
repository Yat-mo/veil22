import AppKit
import Foundation
import Security
import SwiftUI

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

func formatBytes(_ bytes: UInt64) -> String {
    let d = Double(bytes)
    if d < 1024 { return "\(bytes) B" }
    if d < 1024 * 1024 { return String(format: "%.1f KB", d / 1024) }
    if d < 1024 * 1024 * 1024 { return String(format: "%.2f MB", d / (1024 * 1024)) }
    return String(format: "%.2f GB", d / (1024 * 1024 * 1024))
}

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
                    return "設定系統代理失敗（\(svc)）：可能需要管理員權限"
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

// MARK: - Controller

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
    @Published var showTuning: Bool = false
    @Published var showLogs: Bool = false
    @Published var portText: String = "10808"

    var onStateChange: ((ConnectionPhase) -> Void)?

    private var process: Process?
    private var statsPort: Int = 0
    private var statsToken: String = ""
    private var pollTimer: Timer?
    private var proxyServicesTouched: [String] = []
    private var settingsURL: URL

    init() {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
            .appendingPathComponent("Veil22", isDirectory: true)
        try? FileManager.default.createDirectory(at: base, withIntermediateDirectories: true)
        settingsURL = base.appendingPathComponent("settings.json")
        loadSettings()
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
            try? await Task.sleep(nanoseconds: 2_400_000_000)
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
        showToast("已新增節點：\(prof.name)")
        return true
    }

    func deleteProfile(_ prof: NodeProfile) {
        let wasRunningThis = (phase == .running || phase == .starting) && settings.selectedID == prof.id
        settings.profiles.removeAll { $0.id == prof.id }
        if settings.selectedID == prof.id {
            settings.selectedID = settings.profiles.first?.id
        }
        saveSettings()
        if wasRunningThis {
            stop()
        }
    }

    func selectProfile(_ prof: NodeProfile) {
        guard settings.selectedID != prof.id else { return }
        settings.selectedID = prof.id
        saveSettings()
        if phase == .running {
            restart()
        }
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
        case .running, .starting:
            stop()
        case .stopped, .failed:
            start()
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
            phase = .failed("找不到內嵌 veil22 引擎執行檔")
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
                    // Never echo raw veil22:// URI secrets into logs.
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
                    let last = self.logs.last ?? "exit \(proc.terminationStatus)"
                    self.phase = .failed(last)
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
            if !silent { showToast("已開啟系統代理（127.0.0.1:\(settings.listenPort)）") }
        } else {
            proxyServicesTouched = []
            if !silent { showToast("已關閉並還原系統代理") }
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
            // Engine still booting during initial ticks.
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
                    showToast("隧道延遲：\(ms) ms")
                } else {
                    showToast("測速失敗：\(rep.error ?? "無法連線")")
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
        showToast("已複製終端機代理指令")
    }
}

// MARK: - SwiftUI Interface

struct PopoverView: View {
    @ObservedObject var ctl: VeilController

    private let bgSurface = Color(red: 0.08, green: 0.09, blue: 0.11)
    private let cardSurface = Color(red: 0.13, green: 0.145, blue: 0.175)
    private let borderColor = Color.white.opacity(0.08)
    private let accentMint = Color(red: 0.16, green: 0.82, blue: 0.56)
    private let accentAmber = Color(red: 0.96, green: 0.72, blue: 0.24)
    private let accentRose = Color(red: 0.94, green: 0.36, blue: 0.38)

    private var statusColor: Color {
        switch ctl.phase {
        case .running: return accentMint
        case .starting: return accentAmber
        case .stopped: return Color.white.opacity(0.35)
        case .failed: return accentRose
        }
    }

    private var statusLabel: String {
        switch ctl.phase {
        case .running:
            if let up = ctl.status?.uptime_sec {
                return "已連線 · \(formatUptime(up))"
            }
            return "已連線"
        case .starting: return "正在握手..."
        case .stopped: return "未連線"
        case .failed: return "連線異常"
        }
    }

    var body: some View {
        ZStack(alignment: .bottom) {
            VStack(spacing: 12) {
                headerBar
                powerCard
                if ctl.phase == .running || ctl.phase == .starting {
                    telemetryGrid
                }
                if case .failed(let msg) = ctl.phase {
                    Text(msg)
                        .font(.system(size: 11))
                        .foregroundColor(accentRose)
                        .lineLimit(2)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(8)
                        .background(accentRose.opacity(0.12))
                        .cornerRadius(8)
                }
                nodeSection
                if ctl.showImport { importDrawer }
                quickActionsRow
                if ctl.showTuning { tuningDrawer }
                if ctl.showLogs { logDrawer }
                footerBar
            }
            .padding(14)

            if let t = ctl.toast {
                Text(t)
                    .font(.system(size: 11, weight: .medium))
                    .foregroundColor(.white)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 6)
                    .background(Color.black.opacity(0.86))
                    .overlay(RoundedRectangle(cornerRadius: 8).stroke(Color.white.opacity(0.14), lineWidth: 1))
                    .cornerRadius(8)
                    .padding(.bottom, 10)
                    .transition(.opacity)
            }
        }
        .frame(width: 348)
        .background(bgSurface)
        .preferredColorScheme(.dark)
        .onAppear { ctl.portText = "\(ctl.settings.listenPort)" }
    }

    private var headerBar: some View {
        HStack(spacing: 8) {
            Circle()
                .fill(statusColor)
                .frame(width: 8, height: 8)
                .shadow(color: ctl.phase == .running ? accentMint.opacity(0.7) : .clear, radius: 4)
            Text("Veil22")
                .font(.system(size: 15, weight: .semibold, design: .rounded))
                .foregroundColor(.white)
            Text("v1.1")
                .font(.system(size: 10, weight: .medium, design: .monospaced))
                .foregroundColor(.white.opacity(0.45))
                .padding(.horizontal, 5)
                .padding(.vertical, 2)
                .background(Color.white.opacity(0.06))
                .cornerRadius(4)
            Spacer()
            Text(statusLabel)
                .font(.system(size: 11, weight: .medium, design: .monospaced))
                .foregroundColor(ctl.phase == .running ? accentMint : .white.opacity(0.55))
        }
    }

    private var powerCard: some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                Text(ctl.selectedProfile?.name ?? "尚未匯入節點")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundColor(.white)
                    .lineLimit(1)
                if let p = ctl.selectedProfile {
                    HStack(spacing: 5) {
                        Text(p.mode == "direct-aead" ? "DIRECT" : "PHANTOM-TLS")
                        Text("·")
                        Text(p.cipher.uppercased())
                        if p.pq {
                            Text("· PQ")
                                .foregroundColor(accentMint)
                        }
                    }
                    .font(.system(size: 10, weight: .medium, design: .monospaced))
                    .foregroundColor(.white.opacity(0.52))
                    .lineLimit(1)
                    Text(p.sni.isEmpty ? p.server : "\(p.server)  [\(p.sni)]")
                        .font(.system(size: 10.5, design: .monospaced))
                        .foregroundColor(.white.opacity(0.42))
                        .lineLimit(1)
                } else {
                    Text("按下方「+」貼上 veil22:// 連結")
                        .font(.system(size: 11))
                        .foregroundColor(.white.opacity(0.45))
                }
            }
            Spacer()
            Button(action: { ctl.toggle() }) {
                ZStack {
                    Circle()
                        .fill(ctl.phase == .running ? accentMint : (ctl.phase == .starting ? accentAmber : Color.white.opacity(0.11)))
                        .frame(width: 44, height: 44)
                    Image(systemName: "power")
                        .font(.system(size: 17, weight: .bold))
                        .foregroundColor(ctl.phase == .running || ctl.phase == .starting ? Color.black : Color.white)
                }
            }
            .buttonStyle(.plain)
            .help(ctl.phase == .running ? "斷開連線" : "立即連線")
        }
        .padding(12)
        .background(cardSurface)
        .overlay(RoundedRectangle(cornerRadius: 12).stroke(ctl.phase == .running ? accentMint.opacity(0.35) : borderColor, lineWidth: 1))
        .cornerRadius(12)
    }

    private var telemetryGrid: some View {
        let st = ctl.status
        return HStack(spacing: 8) {
            metricTile(
                title: "下載 ↓",
                value: formatRate(st?.rx_rate_bps ?? 0),
                sub: formatBytes(st?.rx_bytes ?? 0),
                tint: accentMint
            )
            metricTile(
                title: "上載 ↑",
                value: formatRate(st?.tx_rate_bps ?? 0),
                sub: formatBytes(st?.tx_bytes ?? 0),
                tint: Color(red: 0.42, green: 0.72, blue: 1.0)
            )
            Button(action: { ctl.measurePing() }) {
                VStack(alignment: .leading, spacing: 3) {
                    HStack {
                        Text("延遲")
                            .font(.system(size: 10))
                            .foregroundColor(.white.opacity(0.48))
                        Spacer()
                        Image(systemName: ctl.pinging ? "arrow.triangle.2.circlepath" : "bolt.fill")
                            .font(.system(size: 9))
                            .foregroundColor(accentAmber)
                    }
                    Text(ctl.pingMs.map { "\($0) ms" } ?? "測速")
                        .font(.system(size: 12.5, weight: .semibold, design: .monospaced))
                        .foregroundColor(.white)
                    Text("\(st?.sessions ?? 0) 池 · \(st?.active_streams ?? 0) 流")
                        .font(.system(size: 9.5, design: .monospaced))
                        .foregroundColor(.white.opacity(0.42))
                }
                .padding(9)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(cardSurface)
                .overlay(RoundedRectangle(cornerRadius: 10).stroke(borderColor, lineWidth: 1))
                .cornerRadius(10)
            }
            .buttonStyle(.plain)
            .help("點擊即時測試隧道 RTT")
        }
    }

    private func metricTile(title: String, value: String, sub: String, tint: Color) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(title)
                .font(.system(size: 10))
                .foregroundColor(tint.opacity(0.9))
            Text(value)
                .font(.system(size: 12.5, weight: .semibold, design: .monospaced))
                .foregroundColor(.white)
                .lineLimit(1)
                .minimumScaleFactor(0.75)
            Text(sub)
                .font(.system(size: 9.5, design: .monospaced))
                .foregroundColor(.white.opacity(0.42))
        }
        .padding(9)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(cardSurface)
        .overlay(RoundedRectangle(cornerRadius: 10).stroke(borderColor, lineWidth: 1))
        .cornerRadius(10)
    }

    private var nodeSection: some View {
        VStack(spacing: 6) {
            HStack {
                Text("節點（\(ctl.settings.profiles.count)）")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundColor(.white.opacity(0.6))
                Spacer()
                Button(action: pasteFromClipboard) {
                    Label("貼上導入", systemImage: "doc.on.clipboard")
                        .font(.system(size: 10.5))
                }
                .buttonStyle(.plain)
                .foregroundColor(accentMint)
                .padding(.trailing, 6)

                Button(action: { withAnimation(.easeInOut(duration: 0.15)) { ctl.showImport.toggle() } }) {
                    Image(systemName: ctl.showImport ? "minus.circle.fill" : "plus.circle.fill")
                        .font(.system(size: 13))
                        .foregroundColor(.white.opacity(0.75))
                }
                .buttonStyle(.plain)
            }

            if !ctl.settings.profiles.isEmpty {
                ScrollView {
                    VStack(spacing: 4) {
                        ForEach(ctl.settings.profiles) { prof in
                            let selected = prof.id == ctl.selectedProfile?.id
                            HStack(spacing: 8) {
                                Image(systemName: selected ? "checkmark.circle.fill" : "circle")
                                    .font(.system(size: 12))
                                    .foregroundColor(selected ? accentMint : .white.opacity(0.28))
                                VStack(alignment: .leading, spacing: 1) {
                                    Text(prof.name)
                                        .font(.system(size: 12, weight: selected ? .semibold : .regular))
                                        .foregroundColor(.white)
                                        .lineLimit(1)
                                    Text(prof.server)
                                        .font(.system(size: 10, design: .monospaced))
                                        .foregroundColor(.white.opacity(0.42))
                                        .lineLimit(1)
                                }
                                Spacer()
                                Button(action: { ctl.deleteProfile(prof) }) {
                                    Image(systemName: "trash")
                                        .font(.system(size: 10.5))
                                        .foregroundColor(.white.opacity(0.32))
                                }
                                .buttonStyle(.plain)
                            }
                            .padding(.horizontal, 10)
                            .padding(.vertical, 7)
                            .background(selected ? Color.white.opacity(0.08) : cardSurface.opacity(0.6))
                            .cornerRadius(8)
                            .contentShape(Rectangle())
                            .onTapGesture { ctl.selectProfile(prof) }
                        }
                    }
                }
                .frame(maxHeight: 112)
            }
        }
    }

    private func pasteFromClipboard() {
        if let str = NSPasteboard.general.string(forType: .string), str.contains("veil22://") {
            _ = ctl.importURI(str)
        } else {
            ctl.showImport = true
            ctl.showToast("剪貼簿冇偵測到 veil22:// 連結")
        }
    }

    private var importDrawer: some View {
        VStack(spacing: 7) {
            TextField("備註名稱（可留空）", text: $ctl.importName)
                .textFieldStyle(.roundedBorder)
                .font(.system(size: 11.5))
            TextField("veil22://...", text: $ctl.importURI)
                .textFieldStyle(.roundedBorder)
                .font(.system(size: 11, design: .monospaced))
            HStack {
                Spacer()
                Button("取消") {
                    ctl.importName = ""
                    ctl.importURI = ""
                    ctl.showImport = false
                }
                .controlSize(.small)
                Button("儲存節點") {
                    if ctl.importURI(ctl.importURI, customName: ctl.importName) {
                        ctl.importName = ""
                        ctl.importURI = ""
                        ctl.showImport = false
                    }
                }
                .controlSize(.small)
                .buttonStyle(.borderedProminent)
                .tint(accentMint)
            }
        }
        .padding(10)
        .background(cardSurface)
        .overlay(RoundedRectangle(cornerRadius: 10).stroke(borderColor, lineWidth: 1))
        .cornerRadius(10)
    }

    private var quickActionsRow: some View {
        VStack(spacing: 6) {
            HStack(spacing: 8) {
                Button(action: { ctl.setSystemProxy(!ctl.systemProxyActive) }) {
                    HStack(spacing: 5) {
                        Image(systemName: ctl.systemProxyActive ? "network.badge.shield.half.filled" : "network")
                            .font(.system(size: 11))
                        Text(ctl.systemProxyActive ? "系統代理：開" : "系統代理：關")
                            .font(.system(size: 11, weight: .medium))
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 7)
                    .background(ctl.systemProxyActive ? accentMint.opacity(0.2) : cardSurface)
                    .foregroundColor(ctl.systemProxyActive ? accentMint : .white.opacity(0.8))
                    .overlay(RoundedRectangle(cornerRadius: 8).stroke(ctl.systemProxyActive ? accentMint.opacity(0.5) : borderColor, lineWidth: 1))
                    .cornerRadius(8)
                }
                .buttonStyle(.plain)
                .disabled(ctl.phase != .running && !ctl.systemProxyActive)

                Button(action: { ctl.copyTerminalEnv() }) {
                    HStack(spacing: 5) {
                        Image(systemName: "terminal")
                            .font(.system(size: 11))
                        Text("複製指令")
                            .font(.system(size: 11, weight: .medium))
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 7)
                    .background(cardSurface)
                    .foregroundColor(.white.opacity(0.8))
                    .overlay(RoundedRectangle(cornerRadius: 8).stroke(borderColor, lineWidth: 1))
                    .cornerRadius(8)
                }
                .buttonStyle(.plain)
            }

            HStack {
                let hostDisp = ctl.settings.allowLAN ? (primaryLANIP() ?? "0.0.0.0") : "127.0.0.1"
                Text("SOCKS5 / HTTP：\(hostDisp):\(ctl.settings.listenPort)")
                    .font(.system(size: 10.5, design: .monospaced))
                    .foregroundColor(.white.opacity(0.48))
                Spacer()
                Button(action: { withAnimation(.easeInOut(duration: 0.15)) { ctl.showTuning.toggle() } }) {
                    Label("調速", systemImage: "slider.horizontal.3")
                        .font(.system(size: 10.5))
                        .foregroundColor(ctl.showTuning ? accentMint : .white.opacity(0.6))
                }
                .buttonStyle(.plain)
                .padding(.trailing, 8)

                Button(action: { withAnimation(.easeInOut(duration: 0.15)) { ctl.showLogs.toggle() } }) {
                    Label("日誌", systemImage: "text.alignleft")
                        .font(.system(size: 10.5))
                        .foregroundColor(ctl.showLogs ? accentMint : .white.opacity(0.6))
                }
                .buttonStyle(.plain)
            }
            .padding(.top, 2)
        }
    }

    private var tuningDrawer: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("本地埠號")
                    .font(.system(size: 11))
                    .foregroundColor(.white.opacity(0.7))
                Spacer()
                TextField("10808", text: $ctl.portText)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(size: 11, design: .monospaced))
                    .frame(width: 76)
                    .onChange(of: ctl.portText) { v in
                        if let n = Int(v), n >= 1024 && n <= 65535 {
                            ctl.settings.listenPort = n
                            ctl.saveSettings()
                        }
                    }
            }

            HStack {
                Text("並發外層連線")
                    .font(.system(size: 11))
                    .foregroundColor(.white.opacity(0.7))
                Spacer()
                Picker("", selection: Binding(
                    get: { ctl.settings.poolConnections },
                    set: { ctl.settings.poolConnections = $0; ctl.saveSettings() }
                )) {
                    Text("1").tag(1)
                    Text("2").tag(2)
                    Text("4").tag(4)
                    Text("8").tag(8)
                }
                .pickerStyle(.segmented)
                .frame(width: 148)
            }

            HStack {
                Text("單流窗口 (BDP)")
                    .font(.system(size: 11))
                    .foregroundColor(.white.opacity(0.7))
                Spacer()
                Picker("", selection: Binding(
                    get: { ctl.settings.streamWindowMB },
                    set: { ctl.settings.streamWindowMB = $0; ctl.saveSettings() }
                )) {
                    Text("4M").tag(4)
                    Text("8M").tag(8)
                    Text("16M").tag(16)
                }
                .pickerStyle(.segmented)
                .frame(width: 148)
            }

            Toggle("允許區域網連線（供手機／小火箭接駁）", isOn: Binding(
                get: { ctl.settings.allowLAN },
                set: { ctl.settings.allowLAN = $0; ctl.saveSettings() }
            ))
            .font(.system(size: 11))
            .toggleStyle(.switch)
            .controlSize(.mini)

            if ctl.phase == .running {
                Button("套用並重啟隧道") { ctl.restart() }
                    .font(.system(size: 11, weight: .medium))
                    .controlSize(.small)
                    .frame(maxWidth: .infinity)
            }
        }
        .padding(10)
        .background(cardSurface)
        .overlay(RoundedRectangle(cornerRadius: 10).stroke(borderColor, lineWidth: 1))
        .cornerRadius(10)
    }

    private var logDrawer: some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: 2) {
                ForEach(Array(ctl.logs.suffix(40).enumerated()), id: \.offset) { _, line in
                    Text(line)
                        .font(.system(size: 9.5, design: .monospaced))
                        .foregroundColor(.white.opacity(0.65))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
            .padding(8)
        }
        .frame(height: 110)
        .background(Color.black.opacity(0.45))
        .overlay(RoundedRectangle(cornerRadius: 8).stroke(borderColor, lineWidth: 1))
        .cornerRadius(8)
    }

    private var footerBar: some View {
        HStack {
            Text("單檔原生 · 低記憶體")
                .font(.system(size: 10))
                .foregroundColor(.white.opacity(0.3))
            Spacer()
            Button("結束 Veil22") {
                ctl.shutdownForQuit()
                NSApplication.shared.terminate(nil)
            }
            .buttonStyle(.plain)
            .font(.system(size: 10.5))
            .foregroundColor(.white.opacity(0.48))
        }
        .padding(.top, 2)
    }
}

// MARK: - AppDelegate (Menu Bar StatusItem + Popover)

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    private var statusItem: NSStatusItem!
    private var popover: NSPopover!
    private let controller = VeilController()
    private var eventMonitor: Any?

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
        pop.contentViewController = NSHostingController(rootView: PopoverView(ctl: controller))
        popover = pop
    }

    func applicationWillTerminate(_ notification: Notification) {
        controller.shutdownForQuit()
    }

    private func updateMenuBarIcon(_ phase: ConnectionPhase) {
        guard let btn = statusItem.button else { return }
        let symbol: String
        switch phase {
        case .running: symbol = "shield.checkered"
        case .starting: symbol = "shield.lefthalf.filled"
        case .stopped: symbol = "shield"
        case .failed: symbol = "exclamationmark.shield"
        }
        let img = NSImage(systemSymbolName: symbol, accessibilityDescription: "Veil22")
        img?.isTemplate = true
        btn.image = img
        btn.contentTintColor = (phase == .running) ? NSColor(red: 0.16, green: 0.82, blue: 0.56, alpha: 1) : nil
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
