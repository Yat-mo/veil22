import AppKit
import SwiftUI
import UniformTypeIdentifiers

// MARK: - VeilController (single source of truth for both Main Window & Menu Bar Popover)

@MainActor
final class VeilController: ObservableObject {
    @Published var settings: StoredSettings = StoredSettings()
    @Published var phase: ConnectionPhase = .stopped
    @Published var status: EngineStatus?
    @Published var pingMs: Int64?
    @Published var pinging: Bool = false
    @Published var systemProxyActive: Bool = false
    @Published var toast: String?

    // Live dashboard histories
    @Published var rxHistory: [Double] = Array(repeating: 0, count: 28)
    @Published var connHistory: [Double] = Array(repeating: 0, count: 12)
    @Published var memHistory: [Double] = Array(repeating: 0, count: 20)

    // Network detection (outbound IP check)
    @Published var ipInfo: IPCheckReply?
    @Published var checkingIP: Bool = false
    @Published var ipError: String?

    // Per-node latency cache (ms; 0 = testing, -1 = timeout)
    @Published var nodeDelays: [UUID: Int64] = [:]
    @Published var batchTesting: Bool = false

    // Navigation & interactive state
    @Published var activeTab: NavTab = .dashboard
    @Published var hasAnimatedEntry: Bool = false
    @Published var nodeSearch: String = ""
    @Published var showImport: Bool = false
    @Published var importName: String = ""
    @Published var importURI: String = ""
    @Published var editingProfileID: UUID? = nil

    // Rules editor & tester state
    @Published var customRulesText: String = ""
    @Published var bypassDomainsText: String = ""
    @Published var directDNSText: String = "223.5.5.5, 119.29.29.29"
    @Published var quickRuleDomain: String = ""
    @Published var quickRuleAction: String = "DIRECT"
    @Published var ruleTestInput: String = ""
    @Published var ruleTestProto: String = "tcp"
    @Published var ruleTestResult: RuleTestReply?

    // Connections & Logs
    @Published var connections: [ConnRecord] = []
    @Published var connFilter: String = "all"
    @Published var connSearch: String = ""
    @Published var logs: [String] = []
    @Published var logFilter: String = "all"

    @Published var portText: String = "10808"

    var onStateChange: ((ConnectionPhase) -> Void)?
    var onOpenMainWindow: (() -> Void)?
    var onThemeChange: ((String) -> Void)?

    // Dedicated direct loopback session — never routes Bearer token through system proxy.
    private let loopbackSession: URLSession = {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.connectionProxyDictionary = [:]
        cfg.httpShouldSetCookies = false
        cfg.requestCachePolicy = .reloadIgnoringLocalCacheData
        return URLSession(configuration: cfg)
    }()
    private let decoder = JSONDecoder()
    private let encoder = JSONEncoder()
    private let prettyEncoder: JSONEncoder = {
        let e = JSONEncoder()
        e.outputFormatting = [.prettyPrinted]
        return e
    }()
    private let pingQueue = DispatchQueue(label: "com.veil22.ping", qos: .utility, attributes: .concurrent)

    private var process: Process?
    private var statsPort: Int = 0
    private var statsToken: String = ""
    private var activeEnginePort: Int = 10808
    private var sessionGen: UInt64 = 0
    private var pollTimer: Timer?
    private var pollInFlight: Bool = false
    private var uiVisible: Bool = true
    private var restartTask: Task<Void, Never>?
    private var proxyServicesTouched: [String] = []
    private var cachedLANIP: String?
    private var hasShutDown: Bool = false
    private let settingsURL: URL
    private let rulesURL: URL

    init() {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
            .appendingPathComponent("Veil22", isDirectory: true)
        try? FileManager.default.createDirectory(at: base, withIntermediateDirectories: true)
        settingsURL = base.appendingPathComponent("settings.json")
        rulesURL = base.appendingPathComponent("rules.json")
        loadSettings()
        syncTextBuffersFromSettings()
    }

    func syncTextBuffersFromSettings() {
        portText = "\(settings.listenPort)"
        customRulesText = settings.ruleOptions.custom_rules.joined(separator: "\n")
        bypassDomainsText = settings.bypassDomains.joined(separator: "\n")
        directDNSText = settings.ruleOptions.direct_dns.joined(separator: ", ")
        cachedLANIP = primaryLANIP()
    }

    func setUIVisible(_ visible: Bool) {
        uiVisible = visible
        if visible {
            cachedLANIP = primaryLANIP()
            if process != nil && pollTimer == nil {
                startPolling()
            }
        } else if phase == .running {
            pollTimer?.invalidate()
            pollTimer = nil
        }
    }

    var selectedProfile: NodeProfile? {
        if let id = settings.selectedID, let found = settings.profiles.first(where: { $0.id == id }) {
            return found
        }
        return settings.profiles.first
    }

    var filteredProfiles: [NodeProfile] {
        let q = nodeSearch.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty else { return settings.profiles }
        return settings.profiles.filter {
            $0.name.lowercased().contains(q) || $0.server.lowercased().contains(q) || $0.sni.lowercased().contains(q)
        }
    }

    var filteredConnections: [ConnRecord] {
        let q = connSearch.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return connections.filter { rec in
            if connFilter != "all" && rec.action != connFilter { return false }
            if !q.isEmpty && !rec.target.lowercased().contains(q) && !rec.rule.lowercased().contains(q) {
                return false
            }
            return true
        }
    }

    var filteredLogs: [String] {
        switch logFilter {
        case "conn":
            return logs.filter { $0.contains("[connected]") || $0.contains("listening") || $0.contains("啟動") }
        case "route":
            return logs.filter { $0.contains("[route]") || $0.contains("[rules]") }
        case "err":
            return logs.filter {
                let l = $0.lowercased()
                return l.contains("err") || l.contains("fail") || l.contains("warn")
                    || $0.contains("失敗") || $0.contains("錯誤")
            }
        default:
            return logs
        }
    }

    var listenAddress: String {
        "\(settings.allowLAN ? "0.0.0.0" : "127.0.0.1"):\(settings.listenPort)"
    }

    var effectiveBypassDomains: [String] {
        settings.routeMode == "global" ? ["127.0.0.1", "localhost", "[::1]"] : settings.bypassDomains
    }

    var customRuleCount: Int {
        if let st = status?.custom_rule_count { return st }
        return settings.ruleOptions.custom_rules.filter {
            let t = $0.trimmingCharacters(in: .whitespacesAndNewlines)
            let l = t.lowercased()
            return !t.isEmpty && !t.hasPrefix("#") && !t.hasPrefix("//") && l != "rules:" && l != "payload:"
        }.count
    }

    var lanIPDisplay: String {
        if let c = cachedLANIP { return c }
        let ip = primaryLANIP()
        cachedLANIP = ip
        return ip ?? "127.0.0.1"
    }

    var memMBDisplay: String {
        guard let b = status?.mem_bytes, b > 0 else { return "—" }
        return String(format: "%.1f MB", Double(b) / (1024 * 1024))
    }

    // MARK: - Persistence & Small Helpers

    private func resetHistories() {
        rxHistory = Array(repeating: 0, count: 28)
        connHistory = Array(repeating: 0, count: 12)
        memHistory = Array(repeating: 0, count: 20)
    }

    private func appendCapped(_ arr: inout [Double], _ value: Double, limit: Int) {
        arr.append(value.isFinite ? max(0, value) : 0)
        if arr.count > limit { arr.removeFirst(arr.count - limit) }
    }

    private func copy(_ text: String, toast msg: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        showToast(msg)
    }

    func loadSettings() {
        guard let data = try? Data(contentsOf: settingsURL),
              let decoded = try? decoder.decode(StoredSettings.self, from: data) else {
            return
        }
        settings = decoded
    }

    func saveSettings() {
        if let data = try? prettyEncoder.encode(settings) {
            try? writePrivateAtomically(data, to: settingsURL)
        }
        writeRulesFile()
    }

    @discardableResult
    private func writeRulesFile() -> URL? {
        guard let data = try? encoder.encode(settings.ruleOptions) else { return nil }
        do {
            try writePrivateAtomically(data, to: rulesURL)
            return rulesURL
        } catch {
            return nil
        }
    }

    func showToast(_ msg: String) {
        withAnimation(.easeOut(duration: 0.16)) { toast = msg }
        Task {
            try? await Task.sleep(nanoseconds: 2_300_000_000)
            if toast == msg {
                withAnimation(.easeIn(duration: 0.16)) { toast = nil }
            }
        }
    }

    func setThemeMode(_ mode: String) {
        let norm = (mode == "light" || mode == "dark") ? mode : "system"
        settings.themeMode = norm
        saveSettings()
        onThemeChange?(norm)
    }

    // MARK: - Node CRUD

    func beginAddNode() {
        editingProfileID = nil
        importName = ""
        importURI = ""
        showImport = true
    }

    func beginEditNode(_ prof: NodeProfile) {
        editingProfileID = prof.id
        importName = prof.name
        importURI = prof.uri
        showImport = true
    }

    func dismissImportModal() {
        editingProfileID = nil
        showImport = false
    }

    func saveImportModal() -> Bool {
        if let eid = editingProfileID {
            guard var updated = NodeProfile.parse(uri: importURI, fallbackName: importName) else {
                showToast("無效的 veil22:// 連結（需含埠號與金鑰）")
                return false
            }
            updated.id = eid
            let cn = importName.trimmingCharacters(in: .whitespacesAndNewlines)
            if !cn.isEmpty { updated.name = cn }
            if let idx = settings.profiles.firstIndex(where: { $0.id == eid }) {
                let wasActive = (settings.selectedID == eid && phase == .running)
                settings.profiles[idx] = updated
                saveSettings()
                editingProfileID = nil
                importName = ""
                importURI = ""
                showImport = false
                showToast("已更新：\(updated.name)")
                if wasActive { restart() }
                return true
            }
        }
        if importBatch(importURI, customName: importName) > 0 {
            importName = ""
            importURI = ""
            showImport = false
            return true
        }
        return false
    }

    @discardableResult
    func importBatch(_ raw: String, customName: String? = nil) -> Int {
        let parsed = NodeProfile.parseBatch(raw, customName: customName)
        guard !parsed.isEmpty else {
            showToast("無效的 veil22:// 連結（需含埠號與金鑰）")
            return 0
        }
        settings.profiles.append(contentsOf: parsed)
        if settings.selectedID == nil || (parsed.count == 1 && phase != .running && phase != .starting) {
            settings.selectedID = parsed.last?.id
        }
        saveSettings()
        showToast(parsed.count == 1 ? "已新增：\(parsed[0].name)" : "已批次匯入 \(parsed.count) 個節點")
        return parsed.count
    }

    func pasteFromClipboard() {
        if let str = NSPasteboard.general.string(forType: .string),
           str.range(of: "veil22://", options: .caseInsensitive) != nil {
            _ = importBatch(str)
        } else {
            beginAddNode()
            showToast("剪貼簿沒有 veil22:// 連結")
        }
    }

    func copyProfileURI(_ prof: NodeProfile) {
        copy(prof.uri, toast: "已複製連結：\(prof.name)")
    }

    func deleteProfile(_ prof: NodeProfile) {
        let wasRunningThis = (phase == .running || phase == .starting) && settings.selectedID == prof.id
        settings.profiles.removeAll { $0.id == prof.id }
        nodeDelays.removeValue(forKey: prof.id)
        if settings.selectedID == prof.id {
            settings.selectedID = settings.profiles.first?.id
        }
        saveSettings()
        showToast("已刪除：\(prof.name)")
        if wasRunningThis { stop() }
    }

    func selectProfile(_ prof: NodeProfile) {
        guard settings.selectedID != prof.id else { return }
        settings.selectedID = prof.id
        saveSettings()
        if phase == .running { restart() }
    }

    // MARK: - Engine Lifecycle

    private func engineURL() -> URL? {
        if let res = Bundle.main.resourceURL?.appendingPathComponent("veil22"),
           FileManager.default.isExecutableFile(atPath: res.path) {
            return res
        }
        return [
            Bundle.main.bundleURL.deletingLastPathComponent().appendingPathComponent("veil22"),
            URL(fileURLWithPath: "/usr/local/bin/veil22"),
        ].first { FileManager.default.isExecutableFile(atPath: $0.path) }
    }

    func toggle() {
        switch phase {
        case .running, .starting: stop()
        case .stopped, .failed:   start()
        }
    }

    func restart() {
        restartTask?.cancel()
        stop()
        let gen = sessionGen
        restartTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: 220_000_000)
            guard !Task.isCancelled, let self, self.sessionGen == gen else { return }
            self.start()
        }
    }

    func start() {
        restartTask?.cancel()
        restartTask = nil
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

        sessionGen &+= 1
        let gen = sessionGen
        let sPort = findFreeLoopbackPort()
        let token = randomHexToken()
        statsPort = sPort
        statsToken = token
        activeEnginePort = max(1024, min(65535, settings.listenPort))
        pingMs = nil
        status = nil
        ipInfo = nil
        ipError = nil
        connections = []
        resetHistories()
        logs = ["正在啟動 \(prof.name) (\(prof.server))…"]
        phase = .starting
        onStateChange?(phase)

        let clampedConns = max(1, min(16, settings.poolConnections))
        let clampedWinKB = max(1, min(64, settings.streamWindowMB)) * 1024
        var args = [
            "client",
            "-l", "\(settings.allowLAN ? "0.0.0.0" : "127.0.0.1"):\(activeEnginePort)",
            "-conns", "\(clampedConns)",
            "-win-kb", "\(clampedWinKB)",
            "-route", settings.routeMode,
            "-stats", "127.0.0.1:\(sPort)",
        ]
        if let rURL = writeRulesFile() {
            args.append(contentsOf: ["-rules", rURL.path])
        }

        let p = Process()
        p.executableURL = bin
        p.arguments = args
        // Pass secrets via environment instead of ps/argv command line.
        var env = ProcessInfo.processInfo.environment
        env["VEIL22_URI"] = prof.uri
        env["VEIL22_STATS_TOKEN"] = token
        p.environment = env

        let errPipe = Pipe()
        p.standardError = errPipe
        p.standardOutput = errPipe

        errPipe.fileHandleForReading.readabilityHandler = { [weak self] fh in
            let data = fh.availableData
            if data.isEmpty {
                fh.readabilityHandler = nil
                return
            }
            guard let str = String(data: data, encoding: .utf8) else { return }
            let filtered = str.components(separatedBy: .newlines).compactMap { raw -> String? in
                let t = raw.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !t.isEmpty, t.range(of: "veil22://", options: .caseInsensitive) == nil else { return nil }
                return t
            }
            guard !filtered.isEmpty else { return }
            Task { @MainActor [weak self] in
                guard let self, self.sessionGen == gen else { return }
                var next = self.logs
                next.append(contentsOf: filtered)
                if next.count > 120 { next.removeFirst(next.count - 120) }
                self.logs = next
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
            errPipe.fileHandleForReading.readabilityHandler = nil
            phase = .failed("啟動失敗：\(error.localizedDescription)")
            onStateChange?(phase)
        }
    }

    func stop() {
        restartTask?.cancel()
        restartTask = nil
        sessionGen &+= 1
        if systemProxyActive {
            setSystemProxy(false, silent: true)
        }
        phase = .stopped
        stopProcessOnly()
        status = nil
        pingMs = nil
        ipInfo = nil
        ipError = nil
        resetHistories()
        onStateChange?(.stopped)
    }

    func shutdownForQuit() {
        guard !hasShutDown else { return }
        hasShutDown = true
        restartTask?.cancel()
        if systemProxyActive {
            _ = SystemProxyHelper.apply(
                enabled: false,
                port: activeEnginePort,
                services: proxyServicesTouched,
                bypassDomains: []
            )
            systemProxyActive = false
            proxyServicesTouched = []
        }
        stopProcessOnly()
    }

    private func stopProcessOnly() {
        pollTimer?.invalidate()
        pollTimer = nil
        pollInFlight = false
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
        let port = activeEnginePort
        let bypass = effectiveBypassDomains
        let existing = proxyServicesTouched
        Task.detached(priority: .userInitiated) {
            let svcs = enable ? SystemProxyHelper.activeServices() : (existing.isEmpty ? SystemProxyHelper.activeServices() : existing)
            let err = SystemProxyHelper.apply(enabled: enable, port: port, services: svcs, bypassDomains: bypass)
            await MainActor.run { [weak self] in
                guard let self else { return }
                if let err {
                    if !silent { self.showToast(err) }
                    return
                }
                self.systemProxyActive = enable
                self.proxyServicesTouched = enable ? svcs : []
                if !silent { self.showToast(enable ? "已開啟系統代理" : "已關閉系統代理") }
            }
        }
    }

    private func refreshSystemProxyBypassIfActive() {
        guard systemProxyActive else { return }
        let existing = proxyServicesTouched
        let bypass = effectiveBypassDomains
        Task.detached(priority: .utility) {
            let svcs = existing.isEmpty ? SystemProxyHelper.activeServices() : existing
            SystemProxyHelper.updateBypassDomainsOnly(services: svcs, bypassDomains: bypass)
        }
    }

    // MARK: - Polling & Control API

    private func startPolling() {
        pollTimer?.invalidate()
        let t = Timer(timeInterval: 1.0, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                await self?.pollOnce()
            }
        }
        t.tolerance = 0.25
        RunLoop.main.add(t, forMode: .common)
        pollTimer = t
        Task {
            try? await Task.sleep(nanoseconds: 240_000_000)
            await pollOnce()
        }
    }

    private func pollOnce() async {
        guard !pollInFlight, process != nil else { return }
        pollInFlight = true
        defer { pollInFlight = false }
        await fetchStatus()
        if activeTab == .connections && uiVisible {
            await fetchConnections()
        }
    }

    private func apiRequest(_ path: String, method: String = "GET", timeout: TimeInterval = 2.0, body: Data? = nil) -> URLRequest? {
        guard process != nil, statsPort > 0,
              let url = URL(string: "http://127.0.0.1:\(statsPort)\(path)") else { return nil }
        var req = URLRequest(url: url, timeoutInterval: timeout)
        req.httpMethod = method
        req.setValue("Bearer \(statsToken)", forHTTPHeaderField: "Authorization")
        if let body {
            req.httpBody = body
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        return req
    }

    private func fetchStatus() async {
        let gen = sessionGen
        let wantLogs = (activeTab == .logs)
        guard let req = apiRequest(wantLogs ? "/status?logs=1" : "/status", timeout: 1.5) else { return }
        do {
            let (data, resp) = try await loopbackSession.data(for: req)
            guard sessionGen == gen, (resp as? HTTPURLResponse)?.statusCode == 200 else { return }
            let st = try decoder.decode(EngineStatus.self, from: data)
            if status != st { status = st }
            if st.ping_ms > 0 {
                if pingMs != st.ping_ms { pingMs = st.ping_ms }
                if let sid = selectedProfile?.id, nodeDelays[sid] != st.ping_ms {
                    nodeDelays[sid] = st.ping_ms
                }
            }
            if wantLogs, let l = st.logs, !l.isEmpty, logs != l { logs = l }

            appendCapped(&rxHistory, st.rx_rate_bps, limit: 28)
            appendCapped(&connHistory, Double(max(0, st.active_conns)), limit: 12)
            if let mb = st.mem_bytes {
                appendCapped(&memHistory, Double(mb) / (1024 * 1024), limit: 20)
            }

            if phase == .starting {
                phase = .running
                onStateChange?(.running)
                if !uiVisible {
                    pollTimer?.invalidate()
                    pollTimer = nil
                }
            }
        } catch {}
    }

    func fetchConnections() async {
        let gen = sessionGen
        guard let req = apiRequest("/connections", timeout: 1.5) else { return }
        do {
            let (data, resp) = try await loopbackSession.data(for: req)
            guard sessionGen == gen, (resp as? HTTPURLResponse)?.statusCode == 200 else { return }
            let rep = try decoder.decode(ConnectionsReply.self, from: data)
            if connections != rep.items { connections = rep.items }
        } catch {}
    }

    func clearConnections() {
        connections = []
        if let req = apiRequest("/connections", method: "DELETE") {
            Task { _ = try? await loopbackSession.data(for: req) }
        }
        showToast("已清空連線記錄")
    }

    func clearLogs() {
        logs = []
        if let req = apiRequest("/logs", method: "DELETE") {
            Task { _ = try? await loopbackSession.data(for: req) }
        }
        showToast("已清空日誌")
    }

    func measurePing() {
        guard let req = apiRequest("/ping", method: "POST", timeout: 8.0), !pinging else { return }
        let gen = sessionGen
        let sid = selectedProfile?.id
        pinging = true
        Task {
            defer { pinging = false }
            do {
                let (data, _) = try await loopbackSession.data(for: req)
                guard sessionGen == gen else { return }
                let rep = try decoder.decode(PingReply.self, from: data)
                if rep.ok, let ms = rep.ping_ms {
                    pingMs = ms
                    if let sid, settings.profiles.contains(where: { $0.id == sid }) { nodeDelays[sid] = ms }
                } else {
                    if let sid, settings.profiles.contains(where: { $0.id == sid }) { nodeDelays[sid] = -1 }
                    showToast("測速失敗")
                }
            } catch {
                guard sessionGen == gen else { return }
                if let sid, settings.profiles.contains(where: { $0.id == sid }) { nodeDelays[sid] = -1 }
                showToast("測速逾時")
            }
        }
    }

    func testNode(_ prof: NodeProfile) {
        if phase == .running && selectedProfile?.id == prof.id {
            nodeDelays[prof.id] = 0
            measurePing()
            return
        }
        nodeDelays[prof.id] = 0
        let host = prof.hostOnly, port = prof.portOnly, id = prof.id
        pingQueue.async { [weak self] in
            let rtt = tcpPingHost(host, port: port)
            Task { @MainActor [weak self] in
                guard let self, self.settings.profiles.contains(where: { $0.id == id }) else { return }
                self.nodeDelays[id] = rtt
            }
        }
    }

    func testAllNodes() {
        guard !settings.profiles.isEmpty, !batchTesting else { return }
        batchTesting = true
        let list = settings.profiles
        for p in list { nodeDelays[p.id] = 0 }
        let sem = DispatchSemaphore(value: 6)
        let grp = DispatchGroup()
        for p in list {
            let h = p.hostOnly, pt = p.portOnly, pid = p.id
            grp.enter()
            pingQueue.async { [weak self] in
                sem.wait()
                let rtt = tcpPingHost(h, port: pt)
                sem.signal()
                Task { @MainActor [weak self] in
                    if let self, self.settings.profiles.contains(where: { $0.id == pid }) {
                        self.nodeDelays[pid] = rtt
                    }
                    grp.leave()
                }
            }
        }
        grp.notify(queue: .main) { [weak self] in
            guard let self else { return }
            if self.phase == .running { self.measurePing() }
            self.batchTesting = false
            self.showToast("已完成 \(list.count) 個節點測速")
        }
    }

    func checkIP() {
        guard !checkingIP else { return }
        guard let req = apiRequest("/check-ip", method: "POST", timeout: 10.0) else {
            showToast("請先啟動連線再檢測出口 IP")
            return
        }
        let gen = sessionGen
        checkingIP = true
        ipError = nil
        Task {
            defer { checkingIP = false }
            do {
                let (data, _) = try await loopbackSession.data(for: req)
                guard sessionGen == gen else { return }
                let rep = try decoder.decode(IPCheckReply.self, from: data)
                if rep.ok {
                    ipInfo = rep
                    ipError = nil
                } else {
                    ipError = rep.error ?? "檢測失敗"
                }
            } catch {
                if sessionGen == gen { ipError = "檢測逾時" }
            }
        }
    }

    func setRouteMode(_ mode: String) {
        let normalized = (mode == "global" || mode == "direct") ? mode : "rule"
        guard settings.routeMode != normalized else { return }
        withAnimation(.spring(response: 0.24, dampingFraction: 0.82)) {
            settings.routeMode = normalized
        }
        saveSettings()
        refreshSystemProxyBypassIfActive()
        let label = routeModeLongLabel(normalized)
        guard let req = apiRequest("/route?mode=\(normalized)", method: "POST") else {
            showToast("已設為\(label)")
            return
        }
        Task {
            do {
                let (_, resp) = try await loopbackSession.data(for: req)
                showToast((resp as? HTTPURLResponse)?.statusCode == 200 ? "已切換為\(label)" : "已保存，重連後生效")
            } catch {
                showToast("已保存，重連後生效")
            }
        }
    }

    func pushRuleOptions(toastMsg: String? = nil) {
        saveSettings()
        guard let body = try? encoder.encode(settings.ruleOptions),
              let req = apiRequest("/rules", method: "POST", body: body) else {
            if let m = toastMsg { showToast(m) }
            return
        }
        Task {
            do {
                let (_, resp) = try await loopbackSession.data(for: req)
                if (resp as? HTTPURLResponse)?.statusCode == 200 {
                    if let m = toastMsg { showToast(m) }
                } else {
                    showToast("已保存，重連後生效")
                }
            } catch {
                showToast("已保存，重連後生效")
            }
        }
    }

    func applyCustomRulesText() {
        let lines = nonEmptyLines(customRulesText)
        settings.ruleOptions.custom_rules = lines
        pushRuleOptions(toastMsg: "已套用 \(lines.count) 行自訂規則")
    }

    func addQuickCustomRule() {
        var dom = quickRuleDomain.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !dom.isEmpty else { return }
        let line: String
        if dom.contains(",") {
            line = dom
        } else {
            if let range = dom.range(of: "://") {
                dom = String(dom[range.upperBound...])
            }
            if let slash = dom.firstIndex(of: "/") {
                let head = String(dom[..<slash])
                let tail = String(dom[dom.index(after: slash)...])
                if isValidIPAddress(head), let prefix = Int(tail), prefix >= 0 && prefix <= (head.contains(":") ? 128 : 32) {
                    line = "\(head.contains(":") ? "IP-CIDR6" : "IP-CIDR"),\(head)/\(prefix),\(quickRuleAction),no-resolve"
                } else {
                    line = "DOMAIN-SUFFIX,\(head),\(quickRuleAction)"
                }
            } else if isValidIPAddress(dom) {
                line = "\(dom.contains(":") ? "IP-CIDR6" : "IP-CIDR"),\(dom)/\(dom.contains(":") ? 128 : 32),\(quickRuleAction),no-resolve"
            } else {
                line = "DOMAIN-SUFFIX,\(dom),\(quickRuleAction)"
            }
        }
        customRulesText = customRulesText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? line : (customRulesText + "\n" + line)
        quickRuleDomain = ""
        applyCustomRulesText()
    }

    func importRulesFromFile() {
        let panel = NSOpenPanel()
        panel.title = "匯入 Clash / Bettbox 規則檔"
        panel.allowedContentTypes = [.plainText, .yaml, .json, .item]
        panel.allowsMultipleSelection = false
        guard panel.runModal() == .OK, let url = panel.url,
              let content = try? String(contentsOf: url, encoding: .utf8) else { return }
        let trimmed = content.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasPrefix("{"), let data = trimmed.data(using: .utf8),
           let parsed = try? decoder.decode(RuleOptionsConfig.self, from: data) {
            settings.ruleOptions = parsed
            syncTextBuffersFromSettings()
            pushRuleOptions(toastMsg: "已匯入 JSON 分流設定")
            return
        }
        let lines = nonEmptyLines(trimmed, dropComments: true)
        customRulesText = customRulesText.isEmpty ? lines.joined(separator: "\n") : (customRulesText + "\n" + lines.joined(separator: "\n"))
        applyCustomRulesText()
    }

    func applyBypassDomains() {
        let lines = nonEmptyLines(bypassDomainsText)
        settings.bypassDomains = lines
        saveSettings()
        refreshSystemProxyBypassIfActive()
        showToast("已更新 \(lines.count) 條排除網域")
    }

    func resetBypassDomains() {
        settings.bypassDomains = bettboxDefaultBypassDomains
        bypassDomainsText = bettboxDefaultBypassDomains.joined(separator: "\n")
        saveSettings()
        refreshSystemProxyBypassIfActive()
        showToast("已還原 Bettbox 預設排除網域")
    }

    func applyDirectDNS() {
        let list = directDNSText
            .components(separatedBy: CharacterSet(charactersIn: ",;\n "))
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        settings.ruleOptions.direct_dns = list.isEmpty ? ["223.5.5.5", "119.29.29.29"] : list
        directDNSText = settings.ruleOptions.direct_dns.joined(separator: ", ")
        pushRuleOptions(toastMsg: "已更新直連 DNS")
    }

    func runRuleTest() {
        let q = ruleTestInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !q.isEmpty else { return }
        if process != nil, statsPort > 0 {
            var comps = URLComponents()
            comps.scheme = "http"
            comps.host = "127.0.0.1"
            comps.port = statsPort
            comps.path = "/rules/test"
            comps.queryItems = [
                URLQueryItem(name: "target", value: q),
                URLQueryItem(name: "proto", value: ruleTestProto),
            ]
            if let url = comps.url {
                var req = URLRequest(url: url, timeoutInterval: 2.0)
                req.setValue("Bearer \(statsToken)", forHTTPHeaderField: "Authorization")
                let gen = sessionGen
                Task {
                    do {
                        let (data, _) = try await loopbackSession.data(for: req)
                        guard sessionGen == gen else { return }
                        ruleTestResult = try decoder.decode(RuleTestReply.self, from: data)
                    } catch {
                        showToast("規則測試失敗")
                    }
                }
                return
            }
        }
        // Offline quick preview when engine is stopped
        var host = q.lowercased()
        if let r = host.range(of: "://") { host = String(host[r.upperBound...]) }
        host = host.components(separatedBy: CharacterSet(charactersIn: "/?#")).first ?? host
        let mode = settings.routeMode
        if mode == "direct" {
            ruleTestResult = RuleTestReply(ok: true, mode: mode, target: host, action: "direct", rule: "DIRECT", error: nil)
        } else if mode == "global" {
            ruleTestResult = RuleTestReply(ok: true, mode: mode, target: host, action: "proxy", rule: "GLOBAL", error: nil)
        } else if host.hasSuffix(".cn") && !host.contains("google") {
            ruleTestResult = RuleTestReply(ok: true, mode: mode, target: host, action: "direct", rule: "CN-TLD (離線預覽)", error: nil)
        } else {
            ruleTestResult = RuleTestReply(ok: true, mode: mode, target: host, action: "proxy", rule: "連線後可精準測試 APNIC 表", error: nil)
        }
    }

    // MARK: - Copy / Backup / Bettbox Integration

    func copyTerminalEnv() {
        let p = settings.listenPort
        copy("export https_proxy=http://127.0.0.1:\(p) http_proxy=http://127.0.0.1:\(p) all_proxy=socks5h://127.0.0.1:\(p)",
             toast: "已複製終端機代理指令")
    }

    func copyEndpoint() {
        let ep = "socks5://\(settings.allowLAN ? lanIPDisplay : "127.0.0.1"):\(settings.listenPort)"
        copy(ep, toast: "已複製 \(ep)")
    }

    func copyLANIP() {
        let ep = "\(lanIPDisplay):\(settings.listenPort)"
        copy(ep, toast: "已複製內網端點 \(ep)")
    }

    func copyBettboxYAML() {
        let raw = selectedProfile?.name ?? "Veil22"
        let safe = raw
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
            .replacingOccurrences(of: "\r", with: " ")
            .replacingOccurrences(of: "\n", with: " ")
        let yaml = """
        proxies:
          - name: "\(safe) (Veil22)"
            type: socks5
            server: 127.0.0.1
            port: \(settings.listenPort)
            udp: true
        """
        copy(yaml, toast: "已複製 Bettbox / Clash 本地節點 YAML")
    }

    func copyLogs() {
        copy(filteredLogs.suffix(80).joined(separator: "\n"), toast: "已複製日誌")
    }

    func exportBackupJSON() {
        let panel = NSSavePanel()
        panel.title = "匯出 Veil22 配置備份"
        panel.nameFieldStringValue = "veil22-backup.json"
        panel.allowedContentTypes = [.json]
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            let data = try prettyEncoder.encode(settings)
            try writePrivateAtomically(data, to: url)
            showToast("已匯出配置備份")
        } catch {
            showToast("匯出失敗：\(error.localizedDescription)")
        }
    }

    func importBackupJSON() {
        let panel = NSOpenPanel()
        panel.title = "還原 Veil22 配置備份"
        panel.allowedContentTypes = [.json]
        panel.allowsMultipleSelection = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        guard let data = try? Data(contentsOf: url),
              let decoded = try? decoder.decode(StoredSettings.self, from: data) else {
            showToast("還原失敗：JSON 格式錯誤")
            return
        }
        settings = decoded
        syncTextBuffersFromSettings()
        pushRuleOptions(toastMsg: "已還原配置（\(decoded.profiles.count) 個節點）")
        onThemeChange?(settings.themeMode)
    }
}
