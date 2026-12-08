import AppKit
import Foundation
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

    // Live dashboard histories (Bettbox-style sparklines)
    @Published var rxHistory: [Double] = Array(repeating: 0, count: 28)
    @Published var txHistory: [Double] = Array(repeating: 0, count: 28)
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
    @Published var testingRule: Bool = false

    // Connections & Logs
    @Published var connections: [ConnRecord] = []
    @Published var connFilter: String = "all" // all | proxy | direct | reject
    @Published var connSearch: String = ""
    @Published var logs: [String] = []
    @Published var logFilter: String = "all" // all | conn | route | err

    // Popover & Settings state
    @Published var showPopoverSettings: Bool = false
    @Published var portText: String = "10808"

    var onStateChange: ((ConnectionPhase) -> Void)?
    var onOpenMainWindow: (() -> Void)?
    var onThemeChange: ((String) -> Void)?

    private var process: Process?
    private var statsPort: Int = 0
    private var statsToken: String = ""
    private var pollTimer: Timer?
    private var pollTick: Int = 0
    private var proxyServicesTouched: [String] = []
    private var settingsURL: URL
    private var rulesURL: URL
    private var persistenceEnabled: Bool

    init(loadDisk: Bool = true) {
        self.persistenceEnabled = loadDisk
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
            .appendingPathComponent("Veil22", isDirectory: true)
        if loadDisk {
            try? FileManager.default.createDirectory(at: base, withIntermediateDirectories: true)
        }
        settingsURL = base.appendingPathComponent("settings.json")
        rulesURL = base.appendingPathComponent("rules.json")
        if loadDisk {
            loadSettings()
        }
        syncTextBuffersFromSettings()
    }

    func syncTextBuffersFromSettings() {
        portText = "\(settings.listenPort)"
        customRulesText = settings.ruleOptions.custom_rules.joined(separator: "\n")
        bypassDomainsText = settings.bypassDomains.joined(separator: "\n")
        directDNSText = settings.ruleOptions.direct_dns.joined(separator: ", ")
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
            return logs.filter { $0.contains("err") || $0.contains("fail") || $0.contains("warn") || $0.contains("失敗") || $0.contains("錯誤") }
        default:
            return logs
        }
    }

    var listenAddress: String {
        let host = settings.allowLAN ? "0.0.0.0" : "127.0.0.1"
        return "\(host):\(settings.listenPort)"
    }

    var effectiveBypassDomains: [String] {
        if settings.routeMode == "global" {
            return ["127.0.0.1", "localhost", "[::1]"]
        }
        return settings.bypassDomains
    }

    var customRuleCount: Int {
        if let st = status?.custom_rule_count { return st }
        return settings.ruleOptions.custom_rules.filter {
            let t = $0.trimmingCharacters(in: .whitespacesAndNewlines)
            return !t.isEmpty && !t.hasPrefix("#") && !t.hasPrefix("//") && t.lowercased() != "rules:" && t.lowercased() != "payload:"
        }.count
    }

    var lanIPDisplay: String {
        primaryLANIP() ?? "127.0.0.1"
    }

    var memMBDisplay: String {
        guard let b = status?.mem_bytes, b > 0 else { return "—" }
        return String(format: "%.1f MB", Double(b) / (1024 * 1024))
    }

    // MARK: - Persistence

    func loadSettings() {
        guard let data = try? Data(contentsOf: settingsURL),
              let decoded = try? JSONDecoder().decode(StoredSettings.self, from: data) else {
            return
        }
        settings = decoded
    }

    func saveSettings() {
        guard persistenceEnabled else { return }
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted]
        if let data = try? enc.encode(settings) {
            try? data.write(to: settingsURL, options: .atomic)
            try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: settingsURL.path)
        }
        writeRulesFile()
    }

    @discardableResult
    private func writeRulesFile() -> URL? {
        guard persistenceEnabled else { return nil }
        if let data = try? JSONEncoder().encode(settings.ruleOptions) {
            try? data.write(to: rulesURL, options: .atomic)
            try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: rulesURL.path)
            return rulesURL
        }
        return nil
    }

    func showToast(_ msg: String) {
        withAnimation(.easeOut(duration: 0.16)) {
            toast = msg
        }
        Task {
            try? await Task.sleep(nanoseconds: 2_300_000_000)
            if toast == msg {
                withAnimation(.easeIn(duration: 0.16)) {
                    toast = nil
                }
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

    func saveImportModal() -> Bool {
        if let eid = editingProfileID {
            guard var updated = NodeProfile.parse(uri: importURI, fallbackName: importName) else {
                showToast("無效的 veil22:// 連結")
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
        let added = importBatch(importURI, customName: importName)
        if added > 0 {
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
            showToast("無效的 veil22:// 連結")
            return 0
        }
        settings.profiles.append(contentsOf: parsed)
        if settings.selectedID == nil || parsed.count == 1 {
            settings.selectedID = parsed.last?.id
        }
        saveSettings()
        if parsed.count == 1 {
            showToast("已新增：\(parsed[0].name)")
        } else {
            showToast("已批次匯入 \(parsed.count) 個節點")
        }
        return parsed.count
    }

    func pasteFromClipboard() {
        if let str = NSPasteboard.general.string(forType: .string), str.contains("veil22://") {
            _ = importBatch(str)
        } else {
            beginAddNode()
            showToast("剪貼簿沒有 veil22:// 連結")
        }
    }

    func copyProfileURI(_ prof: NodeProfile) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(prof.uri, forType: .string)
        showToast("已複製連結：\(prof.name)")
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
        let siblings = [
            Bundle.main.bundleURL.deletingLastPathComponent().appendingPathComponent("veil22"),
            URL(fileURLWithPath: "/usr/local/bin/veil22"),
        ]
        return siblings.first { FileManager.default.isExecutableFile(atPath: $0.path) }
    }

    func toggle() {
        switch phase {
        case .running, .starting: stop()
        case .stopped, .failed:   start()
        }
    }

    func restart() {
        stop()
        Task {
            try? await Task.sleep(nanoseconds: 220_000_000)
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
        ipInfo = nil
        ipError = nil
        connections = []
        rxHistory = Array(repeating: 0, count: 28)
        txHistory = Array(repeating: 0, count: 28)
        connHistory = Array(repeating: 0, count: 12)
        memHistory = Array(repeating: 0, count: 20)
        logs = ["正在啟動 \(prof.name) (\(prof.server))…"]
        phase = .starting
        onStateChange?(phase)

        var args = [
            "client",
            "-uri", prof.uri,
            "-l", listenAddress,
            "-conns", "\(max(1, min(16, settings.poolConnections)))",
            "-win-kb", "\(max(512, settings.streamWindowMB * 1024))",
            "-route", settings.routeMode,
            "-stats", "127.0.0.1:\(sPort)",
            "-token", token,
        ]
        if let rURL = writeRulesFile() {
            args.append(contentsOf: ["-rules", rURL.path])
        }

        let p = Process()
        p.executableURL = bin
        p.arguments = args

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
                    if self.logs.count > 120 { self.logs.removeFirst(self.logs.count - 120) }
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
        ipInfo = nil
        ipError = nil
        rxHistory = Array(repeating: 0, count: 28)
        txHistory = Array(repeating: 0, count: 28)
        connHistory = Array(repeating: 0, count: 12)
        memHistory = Array(repeating: 0, count: 20)
        onStateChange?(.stopped)
    }

    func shutdownForQuit() {
        if systemProxyActive {
            _ = SystemProxyHelper.apply(enabled: false, port: settings.listenPort, services: proxyServicesTouched, bypassDomains: [])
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
        if let err = SystemProxyHelper.apply(enabled: enable, port: settings.listenPort, services: svcs, bypassDomains: effectiveBypassDomains) {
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

    private func refreshSystemProxyBypassIfActive() {
        guard systemProxyActive else { return }
        let svcs = proxyServicesTouched.isEmpty ? SystemProxyHelper.activeServices() : proxyServicesTouched
        _ = SystemProxyHelper.apply(enabled: true, port: settings.listenPort, services: svcs, bypassDomains: effectiveBypassDomains)
    }

    // MARK: - Polling & Control API

    private func startPolling() {
        pollTimer?.invalidate()
        pollTick = 0
        let t = Timer(timeInterval: 1.0, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                await self?.pollOnce()
            }
        }
        RunLoop.main.add(t, forMode: .common)
        pollTimer = t
        Task {
            try? await Task.sleep(nanoseconds: 240_000_000)
            await pollOnce()
        }
    }

    private func pollOnce() async {
        pollTick += 1
        await fetchStatus()
        if activeTab == .connections || pollTick % 3 == 0 {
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
        guard let req = apiRequest("/status?logs=1", timeout: 1.5) else { return }
        do {
            let (data, resp) = try await URLSession.shared.data(for: req)
            guard (resp as? HTTPURLResponse)?.statusCode == 200 else { return }
            let st = try JSONDecoder().decode(EngineStatus.self, from: data)
            status = st
            if st.ping_ms > 0 {
                pingMs = st.ping_ms
                if let sid = selectedProfile?.id { nodeDelays[sid] = st.ping_ms }
            }
            if let l = st.logs, !l.isEmpty { logs = l }

            rxHistory.append(st.rx_rate_bps)
            if rxHistory.count > 28 { rxHistory.removeFirst(rxHistory.count - 28) }
            txHistory.append(st.tx_rate_bps)
            if txHistory.count > 28 { txHistory.removeFirst(txHistory.count - 28) }
            connHistory.append(Double(max(0, st.active_conns)))
            if connHistory.count > 12 { connHistory.removeFirst(connHistory.count - 12) }
            if let mb = st.mem_bytes {
                memHistory.append(Double(mb) / (1024 * 1024))
                if memHistory.count > 20 { memHistory.removeFirst(memHistory.count - 20) }
            }

            if phase == .starting {
                phase = .running
                onStateChange?(.running)
            }
        } catch {
            // Engine still booting.
        }
    }

    func fetchConnections() async {
        guard let req = apiRequest("/connections", timeout: 1.5) else { return }
        do {
            let (data, resp) = try await URLSession.shared.data(for: req)
            guard (resp as? HTTPURLResponse)?.statusCode == 200 else { return }
            let rep = try JSONDecoder().decode(ConnectionsReply.self, from: data)
            connections = rep.items
        } catch {}
    }

    func clearConnections() {
        connections = []
        guard let req = apiRequest("/connections", method: "DELETE") else { return }
        Task { _ = try? await URLSession.shared.data(for: req) }
        showToast("已清空連線記錄")
    }

    func clearLogs() {
        logs = []
        guard let req = apiRequest("/logs", method: "DELETE") else { return }
        Task { _ = try? await URLSession.shared.data(for: req) }
        showToast("已清空日誌")
    }

    func measurePing() {
        guard let req = apiRequest("/ping", method: "POST", timeout: 8.0), !pinging else { return }
        pinging = true
        Task {
            defer { pinging = false }
            do {
                let (data, _) = try await URLSession.shared.data(for: req)
                let rep = try JSONDecoder().decode(PingReply.self, from: data)
                if rep.ok, let ms = rep.ping_ms {
                    pingMs = ms
                    if let sid = selectedProfile?.id { nodeDelays[sid] = ms }
                } else {
                    showToast("測速失敗")
                }
            } catch {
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
        let host = prof.hostOnly
        let port = prof.portOnly
        let id = prof.id
        Task.detached {
            let rtt = tcpPingHost(host, port: port)
            await MainActor.run { [weak self] in
                self?.nodeDelays[id] = rtt
            }
        }
    }

    func testAllNodes() {
        guard !settings.profiles.isEmpty, !batchTesting else { return }
        batchTesting = true
        let list = settings.profiles
        for p in list { nodeDelays[p.id] = 0 }
        Task {
            await withTaskGroup(of: (UUID, Int64).self) { group in
                for p in list {
                    let h = p.hostOnly
                    let pt = p.portOnly
                    let pid = p.id
                    group.addTask {
                        (pid, tcpPingHost(h, port: pt))
                    }
                }
                for await (pid, ms) in group {
                    nodeDelays[pid] = ms
                }
            }
            if phase == .running {
                measurePing()
            }
            batchTesting = false
            showToast("已完成 \(list.count) 個節點測速")
        }
    }

    func checkIP() {
        guard !checkingIP else { return }
        guard let req = apiRequest("/check-ip", method: "POST", timeout: 10.0) else {
            showToast("請先啟動連線再檢測出口 IP")
            return
        }
        checkingIP = true
        ipError = nil
        Task {
            defer { checkingIP = false }
            do {
                let (data, _) = try await URLSession.shared.data(for: req)
                let rep = try JSONDecoder().decode(IPCheckReply.self, from: data)
                if rep.ok {
                    ipInfo = rep
                    ipError = nil
                } else {
                    ipError = rep.error ?? "檢測失敗"
                }
            } catch {
                ipError = "檢測逾時"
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
                let (_, resp) = try await URLSession.shared.data(for: req)
                if (resp as? HTTPURLResponse)?.statusCode == 200 {
                    showToast("已切換為\(label)")
                } else {
                    showToast("已保存，重連後生效")
                }
            } catch {
                showToast("已保存，重連後生效")
            }
        }
    }

    func pushRuleOptions(toastMsg: String? = nil) {
        saveSettings()
        guard let body = try? JSONEncoder().encode(settings.ruleOptions),
              let req = apiRequest("/rules", method: "POST", body: body) else {
            if let m = toastMsg { showToast(m) }
            return
        }
        Task {
            do {
                let (_, resp) = try await URLSession.shared.data(for: req)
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
        let lines = customRulesText
            .replacingOccurrences(of: "\r\n", with: "\n")
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        settings.ruleOptions.custom_rules = lines
        pushRuleOptions(toastMsg: "已套用 \(lines.count) 行自訂規則")
    }

    func addQuickCustomRule() {
        let dom = quickRuleDomain.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !dom.isEmpty else { return }
        let line: String
        if dom.contains(",") {
            line = dom
        } else if dom.contains("/") {
            line = "IP-CIDR,\(dom),\(quickRuleAction),no-resolve"
        } else {
            line = "DOMAIN-SUFFIX,\(dom),\(quickRuleAction)"
        }
        if customRulesText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            customRulesText = line
        } else {
            customRulesText += "\n" + line
        }
        quickRuleDomain = ""
        applyCustomRulesText()
    }

    func importRulesFromFile() {
        let panel = NSOpenPanel()
        panel.title = "匯入 Clash / Bettbox 規則檔"
        panel.allowedContentTypes = [.plainText, .yaml, .json, .item]
        panel.allowsMultipleSelection = false
        if panel.runModal() == .OK, let url = panel.url,
           let content = try? String(contentsOf: url, encoding: .utf8) {
            let trimmed = content.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.hasPrefix("{"), let data = trimmed.data(using: .utf8),
               let parsed = try? JSONDecoder().decode(RuleOptionsConfig.self, from: data) {
                settings.ruleOptions = parsed
                syncTextBuffersFromSettings()
                pushRuleOptions(toastMsg: "已匯入 JSON 分流設定")
                return
            }
            let lines = trimmed
                .replacingOccurrences(of: "\r\n", with: "\n")
                .components(separatedBy: .newlines)
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty && !$0.hasPrefix("#") }
            if customRulesText.isEmpty {
                customRulesText = lines.joined(separator: "\n")
            } else {
                customRulesText += "\n" + lines.joined(separator: "\n")
            }
            applyCustomRulesText()
        }
    }

    func applyBypassDomains() {
        let lines = bypassDomainsText
            .replacingOccurrences(of: "\r\n", with: "\n")
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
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
        if let encoded = q.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed),
           let req = apiRequest("/rules/test?target=\(encoded)&proto=\(ruleTestProto)") {
            testingRule = true
            Task {
                defer { testingRule = false }
                do {
                    let (data, _) = try await URLSession.shared.data(for: req)
                    ruleTestResult = try JSONDecoder().decode(RuleTestReply.self, from: data)
                } catch {
                    showToast("規則測試失敗")
                }
            }
            return
        }
        // Offline quick preview when engine is stopped
        let host = q.lowercased().replacingOccurrences(of: "https://", with: "").replacingOccurrences(of: "http://", with: "").components(separatedBy: "/").first ?? q
        let mode = settings.routeMode
        if mode == "direct" {
            ruleTestResult = RuleTestReply(ok: true, mode: mode, target: host, proto: ruleTestProto, action: "direct", rule: "DIRECT", error: nil)
        } else if mode == "global" {
            ruleTestResult = RuleTestReply(ok: true, mode: mode, target: host, proto: ruleTestProto, action: "proxy", rule: "GLOBAL", error: nil)
        } else if host.hasSuffix(".cn") && !host.contains("google") {
            ruleTestResult = RuleTestReply(ok: true, mode: mode, target: host, proto: ruleTestProto, action: "direct", rule: "CN-TLD (離線預覽)", error: nil)
        } else {
            ruleTestResult = RuleTestReply(ok: true, mode: mode, target: host, proto: ruleTestProto, action: "proxy", rule: "連線後可精準測試 APNIC 表", error: nil)
        }
    }

    // MARK: - Copy / Backup / Bettbox Integration

    func copyTerminalEnv() {
        let p = settings.listenPort
        let cmd = "export https_proxy=http://127.0.0.1:\(p) http_proxy=http://127.0.0.1:\(p) all_proxy=socks5h://127.0.0.1:\(p)"
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(cmd, forType: .string)
        showToast("已複製終端機代理指令")
    }

    func copyEndpoint() {
        let host = settings.allowLAN ? lanIPDisplay : "127.0.0.1"
        let ep = "socks5://\(host):\(settings.listenPort)"
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(ep, forType: .string)
        showToast("已複製 \(ep)")
    }

    func copyLANIP() {
        let ep = "\(lanIPDisplay):\(settings.listenPort)"
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(ep, forType: .string)
        showToast("已複製內網端點 \(ep)")
    }

    func copyBettboxYAML() {
        let name = selectedProfile?.name ?? "Veil22"
        let yaml = """
        proxies:
          - name: "\(name) (Veil22)"
            type: socks5
            server: 127.0.0.1
            port: \(settings.listenPort)
            udp: true
        """
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(yaml, forType: .string)
        showToast("已複製 Bettbox / Clash 本地節點 YAML")
    }

    func copyLogs() {
        let text = filteredLogs.suffix(80).joined(separator: "\n")
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        showToast("已複製日誌")
    }

    func exportBackupJSON() {
        let panel = NSSavePanel()
        panel.title = "匯出 Veil22 配置備份"
        panel.nameFieldStringValue = "veil22-backup.json"
        panel.allowedContentTypes = [.json]
        if panel.runModal() == .OK, let url = panel.url {
            let enc = JSONEncoder()
            enc.outputFormatting = [.prettyPrinted]
            if let data = try? enc.encode(settings) {
                try? data.write(to: url, options: .atomic)
                showToast("已匯出配置備份")
            }
        }
    }

    func importBackupJSON() {
        let panel = NSOpenPanel()
        panel.title = "還原 Veil22 配置備份"
        panel.allowedContentTypes = [.json]
        panel.allowsMultipleSelection = false
        if panel.runModal() == .OK, let url = panel.url,
           let data = try? Data(contentsOf: url),
           let decoded = try? JSONDecoder().decode(StoredSettings.self, from: data) {
            settings = decoded
            syncTextBuffersFromSettings()
            pushRuleOptions(toastMsg: "已還原配置（\(decoded.profiles.count) 個節點）")
            onThemeChange?(settings.themeMode)
        }
    }
}
