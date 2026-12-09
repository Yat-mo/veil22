import AppKit
import Security
import SwiftUI

// MARK: - Alma Native Design Tokens (exact Light / One Dark palette)

enum AlmaTheme {
    private static func dynamic(
        light: (CGFloat, CGFloat, CGFloat),
        dark: (CGFloat, CGFloat, CGFloat),
        alpha: CGFloat = 1
    ) -> Color {
        let ns = NSColor(name: nil) { appearance in
            let isDark = appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
            let c = isDark ? dark : light
            return NSColor(srgbRed: c.0 / 255, green: c.1 / 255, blue: c.2 / 255, alpha: alpha)
        }
        return Color(nsColor: ns)
    }

    static let bg          = dynamic(light: (248, 250, 252), dark: (40, 44, 52))
    static let rail        = dynamic(light: (241, 245, 249), dark: (33, 37, 43))
    static let card        = dynamic(light: (255, 255, 255), dark: (33, 37, 43))
    static let muted       = dynamic(light: (241, 245, 249), dark: (54, 60, 72))
    static let border      = dynamic(light: (226, 232, 240), dark: (62, 68, 81))
    static let borderSoft  = dynamic(light: (235, 240, 245), dark: (52, 57, 68))

    static let fg          = dynamic(light: (26, 26, 26),    dark: (220, 223, 228))
    static let fgSub       = dynamic(light: (30, 41, 59),    dark: (180, 186, 198))
    static let fgMuted     = dynamic(light: (100, 116, 139), dark: (139, 146, 164))

    static let primary     = dynamic(light: (114, 153, 160), dark: (97, 175, 239))
    static let primaryFg   = dynamic(light: (248, 250, 252), dark: (12, 17, 26))
    static let primarySoft = dynamic(light: (114, 153, 160), dark: (97, 175, 239), alpha: 0.14)
    static let primaryRing = dynamic(light: (114, 153, 160), dark: (97, 175, 239), alpha: 0.34)
    static let chartAlt    = dynamic(light: (162, 187, 192), dark: (132, 154, 178))

    static let statusOk    = dynamic(light: (61, 158, 160),  dark: (152, 195, 121))
    static let warn        = dynamic(light: (184, 137, 31),  dark: (229, 192, 123))
    static let danger      = dynamic(light: (196, 92, 92),   dark: (224, 108, 117))
    static let watermark   = dynamic(light: (30, 41, 59),    dark: (220, 223, 228), alpha: 0.045)
}

func loadEmblemNSImage() -> NSImage? {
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

let cachedEmblemImage: NSImage? = loadEmblemNSImage()

// MARK: - Navigation & Enums

enum NavTab: String, CaseIterable, Identifiable {
    case dashboard, proxies, rules, connections, logs, settings

    var id: String { rawValue }

    var title: String {
        switch self {
        case .dashboard:   return "首頁"
        case .proxies:     return "節點"
        case .rules:       return "規則"
        case .connections: return "連線"
        case .logs:        return "日誌"
        case .settings:    return "設定"
        }
    }

    var icon: String {
        switch self {
        case .dashboard:   return "house"
        case .proxies:     return "safari"
        case .rules:       return "arrow.triangle.branch"
        case .connections: return "point.3.connected.trianglepath.dotted"
        case .logs:        return "terminal"
        case .settings:    return "gearshape"
        }
    }

    var activeIcon: String {
        switch self {
        case .dashboard:   return "house.fill"
        case .proxies:     return "safari.fill"
        case .rules:       return "arrow.triangle.branch"
        case .connections: return "point.3.connected.trianglepath.dotted"
        case .logs:        return "terminal.fill"
        case .settings:    return "gearshape.fill"
        }
    }
}

enum ConnectionPhase: Equatable {
    case stopped, starting, running, failed(String)

    var dotColor: Color {
        switch self {
        case .running:  return AlmaTheme.statusOk
        case .starting: return AlmaTheme.warn
        case .stopped:  return AlmaTheme.fgMuted.opacity(0.48)
        case .failed:   return AlmaTheme.danger
        }
    }
}

// MARK: - Bettbox Preset Constants

let bettboxDefaultBypassDomains: [String] = [
    "*.jd.com", "*.360buyimg.com", "*.zhihu.com", "*.zhimg.com", "*.qq.com",
    "localhost", "127.0.0.1", "[::1]", "*.local",
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
]

// MARK: - Shared Helpers

func nonEmptyLines(_ raw: String, dropComments: Bool = false) -> [String] {
    raw.replacingOccurrences(of: "\r\n", with: "\n")
        .components(separatedBy: .newlines)
        .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
        .filter { !$0.isEmpty && (!dropComments || !$0.hasPrefix("#")) }
}

func isValidIPAddress(_ s: String) -> Bool {
    var v4 = in_addr()
    var v6 = in6_addr()
    return s.withCString { c in
        inet_pton(AF_INET, c, &v4) == 1 || inet_pton(AF_INET6, c, &v6) == 1
    }
}

/// Atomically write sensitive JSON with mode 0600 from creation (zero 0644 TOCTOU window).
func writePrivateAtomically(_ data: Data, to url: URL) throws {
    let dir = url.deletingLastPathComponent()
    let tmp = dir.appendingPathComponent(".\(url.lastPathComponent).\(UUID().uuidString).tmp")
    let fd = open(tmp.path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0o600)
    guard fd >= 0 else {
        throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
    }
    var writeErr: Int32 = 0
    data.withUnsafeBytes { raw in
        guard let base = raw.baseAddress else { return }
        var off = 0
        while off < raw.count {
            let n = write(fd, base.advanced(by: off), raw.count - off)
            if n < 0 {
                if errno == EINTR { continue }
                writeErr = errno
                break
            }
            off += n
        }
    }
    _ = fchmod(fd, 0o600)
    close(fd)
    if writeErr != 0 {
        unlink(tmp.path)
        throw NSError(domain: NSPOSIXErrorDomain, code: Int(writeErr))
    }
    if rename(tmp.path, url.path) != 0 {
        let e = errno
        unlink(tmp.path)
        throw NSError(domain: NSPOSIXErrorDomain, code: Int(e))
    }
}

// MARK: - Data Models (backward compatible with v1.1.x settings.json & Android backups)

struct NodeProfile: Identifiable, Codable, Equatable {
    var id: UUID = UUID()
    var name: String
    var uri: String
    var server: String
    var sni: String
    var mode: String
    var cipher: String
    var pq: Bool

    var hostOnly: String {
        if server.hasPrefix("["), let end = server.firstIndex(of: "]") {
            return String(server[server.index(after: server.startIndex)..<end])
        }
        if let first = server.firstIndex(of: ":"), let last = server.lastIndex(of: ":") {
            if first != last { return server } // bare IPv6 without port
            return String(server[..<first])
        }
        return server
    }

    var portOnly: Int {
        let portStr: Substring?
        if server.hasPrefix("["), let end = server.range(of: "]:") {
            portStr = server[end.upperBound...]
        } else if let first = server.firstIndex(of: ":"), let last = server.lastIndex(of: ":"), first == last {
            portStr = server[server.index(after: first)...]
        } else {
            portStr = nil
        }
        if let s = portStr, let p = Int(s), (1...65535).contains(p) { return p }
        return 443
    }

    var regionFlag: String { detectRegionFlag(name) }
    var shortModeLabel: String { mode == "direct-aead" ? "AEAD" : "Phantom" }

    static func parse(uri raw: String, fallbackName: String? = nil) -> NodeProfile? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let comps = URLComponents(string: trimmed),
              comps.scheme?.lowercased() == "veil22",
              let host = comps.host, !host.isEmpty,
              let user = comps.user, !user.isEmpty,
              let port = comps.port, (1...65535).contains(port) else {
            return nil
        }
        let q = Dictionary(
            (comps.queryItems ?? []).map { ($0.name, $0.value ?? "") },
            uniquingKeysWith: { _, last in last }
        )
        let rawMode = (q["mode"]?.isEmpty == false ? q["mode"]! : "phantom-tls").lowercased()
        guard rawMode == "phantom-tls" || rawMode == "direct-aead" else { return nil }
        let formattedHost = host.contains(":") && !host.hasPrefix("[") ? "[\(host)]" : host
        // URLComponents.fragment is already percent-decoded; do not decode a second time.
        let frag = comps.fragment?.trimmingCharacters(in: .whitespacesAndNewlines)
        let fb = fallbackName?.trimmingCharacters(in: .whitespacesAndNewlines)
        let title = (frag?.isEmpty == false ? frag! : nil) ?? (fb?.isEmpty == false ? fb! : nil) ?? host
        let pqStr = (q["pq"] ?? "").lowercased()
        return NodeProfile(
            name: title,
            uri: trimmed,
            server: "\(formattedHost):\(port)",
            sni: q["sni"] ?? "",
            mode: rawMode,
            cipher: (q["cipher"]?.isEmpty == false ? q["cipher"]! : "aes-256-gcm"),
            pq: pqStr != "0" && pqStr != "false"
        )
    }

    static func parseBatch(_ raw: String, customName: String? = nil) -> [NodeProfile] {
        let lines = nonEmptyLines(raw).filter { $0.lowercased().hasPrefix("veil22://") }
        if lines.count == 1, var one = parse(uri: lines[0], fallbackName: customName) {
            if let cn = customName?.trimmingCharacters(in: .whitespacesAndNewlines), !cn.isEmpty {
                one.name = cn
            }
            return [one]
        }
        return lines.compactMap { parse(uri: $0) }
    }
}

struct RuleOptionsConfig: Codable, Equatable {
    var apple_cn_direct: Bool = true
    var microsoft_cn_direct: Bool = true
    var games_cn_direct: Bool = true
    var synology_direct: Bool = true
    var bypass_private: Bool = true
    var block_quic: Bool = true
    var adblock: Bool = false
    var custom_rules: [String] = []
    var direct_dns: [String] = ["223.5.5.5", "119.29.29.29"]

    init() {}

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        apple_cn_direct = try c.decodeIfPresent(Bool.self, forKey: .apple_cn_direct) ?? true
        microsoft_cn_direct = try c.decodeIfPresent(Bool.self, forKey: .microsoft_cn_direct) ?? true
        games_cn_direct = try c.decodeIfPresent(Bool.self, forKey: .games_cn_direct) ?? true
        synology_direct = try c.decodeIfPresent(Bool.self, forKey: .synology_direct) ?? true
        bypass_private = try c.decodeIfPresent(Bool.self, forKey: .bypass_private) ?? true
        block_quic = try c.decodeIfPresent(Bool.self, forKey: .block_quic) ?? true
        adblock = try c.decodeIfPresent(Bool.self, forKey: .adblock) ?? false
        custom_rules = try c.decodeIfPresent([String].self, forKey: .custom_rules) ?? []
        let dns = try c.decodeIfPresent([String].self, forKey: .direct_dns) ?? []
        direct_dns = dns.isEmpty ? ["223.5.5.5", "119.29.29.29"] : dns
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
    var routeMode: String = "rule"
    var themeMode: String = "system"
    var ipMasked: Bool = false
    var ruleOptions: RuleOptionsConfig = RuleOptionsConfig()
    var bypassDomains: [String] = bettboxDefaultBypassDomains

    private enum AndroidKeys: String, CodingKey {
        case listen_port, allow_lan, pool_conns, stream_win_mb
        case route_mode, theme_mode, ip_masked, rule_options
    }

    init() {}

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let a = try decoder.container(keyedBy: AndroidKeys.self)
        profiles = try c.decodeIfPresent([NodeProfile].self, forKey: .profiles) ?? []
        selectedID = try c.decodeIfPresent(UUID.self, forKey: .selectedID)
        let rawPort = try c.decodeIfPresent(Int.self, forKey: .listenPort)
            ?? a.decodeIfPresent(Int.self, forKey: .listen_port) ?? 10808
        listenPort = max(1024, min(65535, rawPort))
        allowLAN = try c.decodeIfPresent(Bool.self, forKey: .allowLAN)
            ?? a.decodeIfPresent(Bool.self, forKey: .allow_lan) ?? false
        let rawConns = try c.decodeIfPresent(Int.self, forKey: .poolConnections)
            ?? a.decodeIfPresent(Int.self, forKey: .pool_conns) ?? 2
        poolConnections = max(1, min(16, rawConns))
        let rawWin = try c.decodeIfPresent(Int.self, forKey: .streamWindowMB)
            ?? a.decodeIfPresent(Int.self, forKey: .stream_win_mb) ?? 8
        streamWindowMB = max(1, min(64, rawWin))
        autoSetSystemProxy = try c.decodeIfPresent(Bool.self, forKey: .autoSetSystemProxy) ?? false
        let rm = try c.decodeIfPresent(String.self, forKey: .routeMode)
            ?? a.decodeIfPresent(String.self, forKey: .route_mode) ?? "rule"
        routeMode = (rm == "global" || rm == "direct") ? rm : "rule"
        let tm = try c.decodeIfPresent(String.self, forKey: .themeMode)
            ?? a.decodeIfPresent(String.self, forKey: .theme_mode) ?? "system"
        themeMode = (tm == "light" || tm == "dark") ? tm : "system"
        ipMasked = try c.decodeIfPresent(Bool.self, forKey: .ipMasked)
            ?? a.decodeIfPresent(Bool.self, forKey: .ip_masked) ?? false
        ruleOptions = try c.decodeIfPresent(RuleOptionsConfig.self, forKey: .ruleOptions)
            ?? a.decodeIfPresent(RuleOptionsConfig.self, forKey: .rule_options) ?? RuleOptionsConfig()
        bypassDomains = try c.decodeIfPresent([String].self, forKey: .bypassDomains) ?? bettboxDefaultBypassDomains
    }
}

struct EngineStatus: Decodable, Equatable {
    let uptime_sec: Int64
    let ping_ms: Int64
    let tx_bytes: UInt64
    let rx_bytes: UInt64
    let tx_rate_bps: Double
    let rx_rate_bps: Double
    let active_conns: Int64
    let direct_conns: UInt64?
    let proxy_conns: UInt64?
    let reject_conns: UInt64?
    let mem_bytes: UInt64?
    let cn_ipv4_ranges: Int?
    let cn_ipv6_ranges: Int?
    let cn_domain_count: Int?
    let custom_rule_count: Int?
    let logs: [String]?
}

struct ConnRecord: Identifiable, Decodable, Equatable {
    let id: UInt64
    let time: String
    let network: String
    let target: String
    let action: String
    let rule: String
}

struct ConnectionsReply: Decodable {
    let items: [ConnRecord]
}

struct PingReply: Decodable {
    let ok: Bool
    let ping_ms: Int64?
}

struct RuleTestReply: Decodable, Equatable {
    let ok: Bool
    let mode: String?
    let target: String?
    let action: String?
    let rule: String?
    let error: String?
}

struct IPCheckReply: Decodable, Equatable {
    let ok: Bool
    let ip: String?
    let country: String?
    let country_code: String?
    let city: String?
    let org: String?
    let error: String?
}

// MARK: - Formatting & Region Helpers

func formatRate(_ bps: Double) -> String {
    let v = bps.isFinite ? max(0, bps) : 0
    if v < 1024 { return String(format: "%.0f B/s", v) }
    if v < 1024 * 1024 { return String(format: "%.1f KB/s", v / 1024) }
    if v < 1024 * 1024 * 1024 { return String(format: "%.2f MB/s", v / (1024 * 1024)) }
    return String(format: "%.2f GB/s", v / (1024 * 1024 * 1024))
}

func formatBytes(_ bytes: UInt64) -> String {
    let v = Double(bytes)
    if v < 1024 { return "\(bytes) B" }
    if v < 1024 * 1024 { return String(format: "%.1f KB", v / 1024) }
    if v < 1024 * 1024 * 1024 { return String(format: "%.2f MB", v / (1024 * 1024)) }
    return String(format: "%.2f GB", v / (1024 * 1024 * 1024))
}

func formatUptime(_ sec: Int64) -> String {
    let s = max(0, sec)
    return String(format: "%02d:%02d:%02d", s / 3600, (s % 3600) / 60, s % 60)
}

func formatShortUptime(_ sec: Int64) -> String {
    let s = max(0, sec)
    let h = s / 3600
    if h > 0 { return String(format: "%d:%02d:%02d", h, (s % 3600) / 60, s % 60) }
    return String(format: "%02d:%02d", (s % 3600) / 60, s % 60)
}

func routeModeDisplayName(_ mode: String) -> String {
    mode == "global" ? "全局" : (mode == "direct" ? "直連" : "規則")
}

func routeModeLongLabel(_ mode: String) -> String {
    mode == "global" ? "全局代理" : (mode == "direct" ? "全部直連" : "規則分流")
}

func countryCodeToFlag(_ code: String) -> String {
    let up = code.uppercased()
    guard up.count == 2 else { return "" }
    var scalars = String.UnicodeScalarView()
    for ch in up.unicodeScalars {
        guard ch.value >= 65 && ch.value <= 90,
              let s = UnicodeScalar(127397 + ch.value) else { return "" }
        scalars.append(s)
    }
    return String(scalars)
}

func maskIP(_ ip: String) -> String {
    if ip.contains(":") { return "****:****:****" }
    let parts = ip.components(separatedBy: ".")
    return parts.count == 4 ? "\(parts[0]).***.***.\(parts[3])" : "***.***.***.***"
}

// Pre-compiled once (avoids compiling 12 NSRegularExpressions on every SwiftUI render); matches HK01/JP02/US1.
private let compiledRegionRules: [(String, NSRegularExpression)] = {
    let defs: [(String, String)] = [
        ("🇭🇰", "🇭🇰|香港|hong\\s*kong|(?<![a-z])hkg?(?![a-z])"),
        ("🇯🇵", "🇯🇵|日本|東京|东京|大阪|京都|tokyo|osaka|japan|(?<![a-z])jpn?(?![a-z])"),
        ("🇺🇸", "🇺🇸|美國|美国|紐約|纽约|洛杉磯|洛杉矶|舊金山|旧金山|西雅圖|西雅图|聖何塞|圣何塞|silicon|dallas|chicago|america|united\\s*states|(?<![a-z])usa?(?![a-z])"),
        ("🇸🇬", "🇸🇬|新加坡|獅城|狮城|singapore|(?<![a-z])sgp?(?![a-z])"),
        ("🇹🇼", "🇹🇼|台灣|台湾|台北|高雄|taiwan|taipei|(?<![a-z])twn?(?![a-z])"),
        ("🇰🇷", "🇰🇷|韓國|韩国|南韓|南韩|首爾|首尔|korea|seoul|(?<![a-z])(?:kor?|kr)(?![a-z])"),
        ("🇬🇧", "🇬🇧|英國|英国|倫敦|伦敦|london|(?<![a-z])(?:uk|gb)(?![a-z])"),
        ("🇩🇪", "🇩🇪|德國|德国|法蘭克福|法兰克福|frankfurt|germany|(?<![a-z])de(?![a-z])"),
        ("🇫🇷", "🇫🇷|法國|法国|巴黎|paris|france|(?<![a-z])fr(?![a-z])"),
        ("🇳🇱", "🇳🇱|荷蘭|荷兰|阿姆斯特丹|amsterdam|(?<![a-z])nl(?![a-z])"),
        ("🇨🇦", "🇨🇦|加拿大|多倫多|多伦多|溫哥華|温哥华|canada|(?<![a-z])ca(?![a-z])"),
        ("🇦🇺", "🇦🇺|澳洲|澳大利亞|澳大利亚|雪梨|悉尼|sydney|(?<![a-z])au(?![a-z])"),
    ]
    return defs.compactMap { flag, pat in
        guard let re = try? NSRegularExpression(pattern: pat, options: [.caseInsensitive]) else { return nil }
        return (flag, re)
    }
}()

func detectRegionFlag(_ name: String) -> String {
    guard !name.isEmpty else { return "" }
    let range = NSRange(name.startIndex..<name.endIndex, in: name)
    for (flag, re) in compiledRegionRules {
        if re.firstMatch(in: name, range: range) != nil { return flag }
    }
    return ""
}

func delayColor(_ ms: Int64) -> Color {
    if ms <= 0 { return AlmaTheme.danger }
    if ms < 160 { return AlmaTheme.statusOk }
    if ms < 350 { return AlmaTheme.warn }
    return AlmaTheme.danger
}

func randomHexToken(bytes count: Int = 24) -> String {
    var buf = [UInt8](repeating: 0, count: count)
    if SecRandomCopyBytes(kSecRandomDefault, count, &buf) != errSecSuccess {
        var rng = SystemRandomNumberGenerator()
        for i in 0..<count { buf[i] = UInt8.random(in: 0...255, using: &rng) }
    }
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
           name.hasPrefix("en") {
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            if getnameinfo(sa, socklen_t(sa.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 {
                return String(cString: host)
            }
        }
        ptr = cur.pointee.ifa_next
    }
    return nil
}

func tcpPingHost(_ host: String, port: Int, timeoutSec: Double = 2.5) -> Int64 {
    var hints = addrinfo()
    hints.ai_socktype = SOCK_STREAM
    hints.ai_family = AF_UNSPEC
    var res: UnsafeMutablePointer<addrinfo>?
    guard getaddrinfo(host, "\(port)", &hints, &res) == 0, let first = res else { return -1 }
    defer { freeaddrinfo(first) }

    let timeoutNs = UInt64(max(0.1, timeoutSec) * 1_000_000_000)
    var cur: UnsafeMutablePointer<addrinfo>? = first
    while let ai = cur {
        let fd = socket(ai.pointee.ai_family, ai.pointee.ai_socktype, ai.pointee.ai_protocol)
        if fd >= 0 {
            let flags = fcntl(fd, F_GETFL, 0)
            _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
            let start = DispatchTime.now().uptimeNanoseconds // exclude DNS time
            let cr = connect(fd, ai.pointee.ai_addr, ai.pointee.ai_addrlen)
            var ok = (cr == 0)
            if !ok && errno == EINPROGRESS {
                let deadline = start &+ timeoutNs
                while true {
                    let now = DispatchTime.now().uptimeNanoseconds
                    if now >= deadline { break }
                    let remMs = Int32(max(1, (deadline - now) / 1_000_000))
                    var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
                    let pr = poll(&pfd, 1, remMs)
                    if pr < 0 && errno == EINTR { continue }
                    if pr > 0 {
                        var soErr: Int32 = 0
                        var len = socklen_t(MemoryLayout<Int32>.size)
                        getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &len)
                        ok = (soErr == 0)
                    }
                    break
                }
            }
            close(fd)
            if ok {
                let elapsed = Int64((DispatchTime.now().uptimeNanoseconds - start) / 1_000_000)
                return max(1, elapsed)
            }
        }
        cur = ai.pointee.ai_next
    }
    return -1
}

// MARK: - macOS System Proxy Helper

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
            // Drain stdout/stderr before waitUntilExit to avoid 64 KiB pipe deadlock.
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            p.waitUntilExit()
            return (p.terminationStatus, String(data: data, encoding: .utf8) ?? "")
        } catch {
            return (-1, error.localizedDescription)
        }
    }

    private static func sanitizedBypass(_ raw: [String]) -> [String] {
        let cleaned = raw
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty && !$0.hasPrefix("-") && $0.lowercased() != "empty" }
        return cleaned.isEmpty ? ["127.0.0.1", "localhost", "[::1]"] : cleaned
    }

    static func activeServices() -> [String] {
        let (code, out) = runNetworkSetup(["-listallnetworkservices"])
        guard code == 0 else { return ["Wi-Fi"] }
        let names = out.components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty && !$0.hasPrefix("An asterisk") && !$0.hasPrefix("*") }
        let preferred = names.filter {
            let l = $0.lowercased()
            return l.contains("wi-fi") || l.contains("ethernet") || l.contains("lan") || l.contains("usb")
        }
        return preferred.isEmpty ? Array(names.prefix(2)) : preferred
    }

    private static func disableService(_ svc: String) {
        _ = runNetworkSetup(["-setsocksfirewallproxystate", svc, "off"])
        _ = runNetworkSetup(["-setwebproxystate", svc, "off"])
        _ = runNetworkSetup(["-setsecurewebproxystate", svc, "off"])
    }

    static func updateBypassDomainsOnly(services: [String], bypassDomains: [String]) {
        let bypass = sanitizedBypass(bypassDomains)
        for svc in services {
            _ = runNetworkSetup(["-setproxybypassdomains", svc] + bypass)
        }
    }

    static func apply(enabled: Bool, port: Int, services: [String], bypassDomains: [String]) -> String? {
        let bypass = sanitizedBypass(bypassDomains)
        var enabledSoFar: [String] = []
        for svc in services {
            if enabled {
                let r1 = runNetworkSetup(["-setsocksfirewallproxy", svc, "127.0.0.1", "\(port)"])
                let r2 = runNetworkSetup(["-setsocksfirewallproxystate", svc, "on"])
                let r3 = runNetworkSetup(["-setwebproxy", svc, "127.0.0.1", "\(port)"])
                let r4 = runNetworkSetup(["-setwebproxystate", svc, "on"])
                let r5 = runNetworkSetup(["-setsecurewebproxy", svc, "127.0.0.1", "\(port)"])
                let r6 = runNetworkSetup(["-setsecurewebproxystate", svc, "on"])
                _ = runNetworkSetup(["-setproxybypassdomains", svc] + bypass)
                if r1.0 != 0 || r2.0 != 0 || r3.0 != 0 || r4.0 != 0 || r5.0 != 0 || r6.0 != 0 {
                    disableService(svc)
                    for prev in enabledSoFar { disableService(prev) }
                    return "設定系統代理失敗（\(svc)）"
                }
                enabledSoFar.append(svc)
            } else {
                disableService(svc)
            }
        }
        return nil
    }
}
