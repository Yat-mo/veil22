import AppKit
import Foundation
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

    // Alma (:root light / [data-theme="dark"] One Dark)
    static let bg          = dynamic(light: (248, 250, 252), dark: (40, 44, 52))     // #F8FAFC / #282C34
    static let rail        = dynamic(light: (241, 245, 249), dark: (33, 37, 43))     // #F1F5F9 / #21252B
    static let card        = dynamic(light: (255, 255, 255), dark: (33, 37, 43))     // #FFFFFF / #21252B
    static let cardAlt     = dynamic(light: (248, 250, 252), dark: (44, 49, 58))     // #F8FAFC / #2C313A
    static let muted       = dynamic(light: (241, 245, 249), dark: (54, 60, 72))     // #F1F5F9 / #363C48
    static let secondary   = dynamic(light: (226, 232, 240), dark: (62, 68, 81))     // #E2E8F0 / #3E4451
    static let border      = dynamic(light: (226, 232, 240), dark: (62, 68, 81))     // #E2E8F0 / #3E4451
    static let borderSoft  = dynamic(light: (235, 240, 245), dark: (52, 57, 68))

    static let fg          = dynamic(light: (26, 26, 26),    dark: (220, 223, 228))  // #1A1A1A / #DCDFE4
    static let fgSub       = dynamic(light: (30, 41, 59),    dark: (180, 186, 198))  // #1E293B / #B4BAC6
    static let fgMuted     = dynamic(light: (100, 116, 139), dark: (139, 146, 164))  // #64748B / #8B92A4

    static let primary     = dynamic(light: (114, 153, 160), dark: (97, 175, 239))   // #7299A0 / #61AFEF
    static let primaryFg   = dynamic(light: (248, 250, 252), dark: (12, 17, 26))     // #F8FAFC / #0C111A
    static let primarySoft = dynamic(light: (114, 153, 160), dark: (97, 175, 239), alpha: 0.14)
    static let primaryRing = dynamic(light: (114, 153, 160), dark: (97, 175, 239), alpha: 0.34)
    static let chartAlt    = dynamic(light: (162, 187, 192), dark: (132, 154, 178))  // Secondary donut slice

    static let statusOk    = dynamic(light: (61, 158, 160),  dark: (152, 195, 121))  // #3D9EA0 / #98C379
    static let warn        = dynamic(light: (184, 137, 31),  dark: (229, 192, 123))  // #B8891F / #E5C07B
    static let danger      = dynamic(light: (196, 92, 92),   dark: (224, 108, 117))  // #C45C5C / #E06C75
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
    case dashboard
    case proxies
    case rules
    case connections
    case logs
    case settings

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
    case stopped
    case starting
    case running
    case failed(String)
}

// MARK: - Bettbox Preset Constants

let bettboxDefaultBypassDomains: [String] = [
    "*.jd.com",
    "*.360buyimg.com",
    "*.zhihu.com",
    "*.zhimg.com",
    "*.qq.com",
    "localhost",
    "127.0.0.1",
    "[::1]",
    "*.local",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
]

let bettboxPresetTestURLs: [(String, String)] = [
    ("Gstatic", "https://www.gstatic.com/generate_204"),
    ("Cloudflare", "https://cp.cloudflare.com/generate_204"),
    ("Apple", "https://www.apple.com/library/test/success.html"),
    ("Google CN", "https://g.cn/generate_204"),
]

// MARK: - Data Models (100% backward compatible with v1.1.x settings.json)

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
        return server.components(separatedBy: ":").first ?? server
    }

    var portOnly: Int {
        if server.hasPrefix("["), let end = server.range(of: "]:") {
            return Int(server[end.upperBound...]) ?? 443
        }
        let parts = server.components(separatedBy: ":")
        return parts.count >= 2 ? (Int(parts.last ?? "") ?? 443) : 443
    }

    var regionFlag: String {
        detectRegionFlag(name)
    }

    var shortModeLabel: String {
        mode == "direct-aead" ? "AEAD" : "Phantom"
    }

    static func parse(uri raw: String, fallbackName: String? = nil) -> NodeProfile? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let comps = URLComponents(string: trimmed),
              comps.scheme == "veil22",
              let host = comps.host, !host.isEmpty,
              let user = comps.user, !user.isEmpty else {
            return nil
        }
        let port = comps.port ?? 443
        let formattedHost = host.contains(":") && !host.hasPrefix("[") ? "[\(host)]" : host
        let server = "\(formattedHost):\(port)"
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

    static func parseBatch(_ raw: String, customName: String? = nil) -> [NodeProfile] {
        let lines = raw
            .replacingOccurrences(of: "\r\n", with: "\n")
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { $0.hasPrefix("veil22://") }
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
    var block_quic: Bool = true      // Matches Bettbox managed.js default ('禁用内核QUIC流量': true)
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
    var routeMode: String = "rule" // "rule" | "global" | "direct"
    var themeMode: String = "system" // "system" | "light" | "dark"
    var ipMasked: Bool = false
    var testURL: String = "https://www.gstatic.com/generate_204"
    var ruleOptions: RuleOptionsConfig = RuleOptionsConfig()
    var bypassDomains: [String] = bettboxDefaultBypassDomains

    init() {}

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        profiles = try c.decodeIfPresent([NodeProfile].self, forKey: .profiles) ?? []
        selectedID = try c.decodeIfPresent(UUID.self, forKey: .selectedID)
        listenPort = try c.decodeIfPresent(Int.self, forKey: .listenPort) ?? 10808
        allowLAN = try c.decodeIfPresent(Bool.self, forKey: .allowLAN) ?? false
        poolConnections = try c.decodeIfPresent(Int.self, forKey: .poolConnections) ?? 2
        streamWindowMB = try c.decodeIfPresent(Int.self, forKey: .streamWindowMB) ?? 8
        autoSetSystemProxy = try c.decodeIfPresent(Bool.self, forKey: .autoSetSystemProxy) ?? false
        let rm = try c.decodeIfPresent(String.self, forKey: .routeMode) ?? "rule"
        routeMode = (rm == "global" || rm == "direct") ? rm : "rule"
        let tm = try c.decodeIfPresent(String.self, forKey: .themeMode) ?? "system"
        themeMode = (tm == "light" || tm == "dark") ? tm : "system"
        ipMasked = try c.decodeIfPresent(Bool.self, forKey: .ipMasked) ?? false
        testURL = try c.decodeIfPresent(String.self, forKey: .testURL) ?? "https://www.gstatic.com/generate_204"
        ruleOptions = try c.decodeIfPresent(RuleOptionsConfig.self, forKey: .ruleOptions) ?? RuleOptionsConfig()
        bypassDomains = try c.decodeIfPresent([String].self, forKey: .bypassDomains) ?? bettboxDefaultBypassDomains
    }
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
    let route_mode: String?
    let direct_conns: UInt64?
    let proxy_conns: UInt64?
    let reject_conns: UInt64?
    let tcp_conns: UInt64?
    let udp_conns: UInt64?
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
    let ok: Bool
    let direct_conns: UInt64?
    let proxy_conns: UInt64?
    let reject_conns: UInt64?
    let tcp_conns: UInt64?
    let udp_conns: UInt64?
    let items: [ConnRecord]
}

struct PingReply: Decodable {
    let ok: Bool
    let ping_ms: Int64?
    let error: String?
}

struct RuleTestReply: Decodable, Equatable {
    let ok: Bool
    let mode: String?
    let target: String?
    let proto: String?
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
    let source: String?
    let latency_ms: Int64?
    let error: String?
}

// MARK: - Formatting & Region Helpers

func formatRate(_ bps: Double) -> String {
    let v = max(0, bps)
    if v < 1024 { return String(format: "%.0f B/s", v) }
    if v < 1024 * 1024 { return String(format: "%.1f KB/s", v / 1024) }
    return String(format: "%.2f MB/s", v / (1024 * 1024))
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
    let h = s / 3600
    let m = (s % 3600) / 60
    let r = s % 60
    return String(format: "%02d:%02d:%02d", h, m, r)
}

func formatShortUptime(_ sec: Int64) -> String {
    let s = max(0, sec)
    let h = s / 3600
    let m = (s % 3600) / 60
    let r = s % 60
    if h > 0 { return String(format: "%d:%02d:%02d", h, m, r) }
    return String(format: "%02d:%02d", m, r)
}

func routeModeDisplayName(_ mode: String) -> String {
    switch mode {
    case "global": return "全局"
    case "direct": return "直連"
    default:       return "規則"
    }
}

func routeModeLongLabel(_ mode: String) -> String {
    switch mode {
    case "global": return "全局代理"
    case "direct": return "全部直連"
    default:       return "規則分流"
    }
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
    if parts.count == 4 { return "\(parts[0]).***.***.\(parts[3])" }
    return "***.***.***.***"
}

// Region detection aligned with Bettbox assets/scripts/managed.js regionDefinitions
func detectRegionFlag(_ name: String) -> String {
    let l = name.lowercased()
    let patterns: [(String, String)] = [
        ("🇭🇰", "🇭🇰|香港|hong\\s*kong|\\bhkg?\\b"),
        ("🇯🇵", "🇯🇵|日本|東京|东京|大阪|京都|tokyo|osaka|japan|\\bjpn?\\b"),
        ("🇺🇸", "🇺🇸|美國|美国|紐約|纽约|洛杉磯|洛杉矶|舊金山|旧金山|西雅圖|西雅图|聖何塞|圣何塞|silicon|dallas|chicago|america|united\\s*states|\\busa?\\b"),
        ("🇸🇬", "🇸🇬|新加坡|獅城|狮城|singapore|\\bsgp?\\b"),
        ("🇹🇼", "🇹🇼|台灣|台湾|台北|高雄|taiwan|taipei|\\btwn?\\b"),
        ("🇰🇷", "🇰🇷|韓國|韩国|南韓|南韩|首爾|首尔|korea|seoul|\\bkor?\\b|\\bkr\\b"),
        ("🇬🇧", "🇬🇧|英國|英国|倫敦|伦敦|london|\\buk\\b|\\bgb\\b"),
        ("🇩🇪", "🇩🇪|德國|德国|法蘭克福|法兰克福|frankfurt|germany|\\bde\\b"),
        ("🇫🇷", "🇫🇷|法國|法国|巴黎|paris|france|\\bfr\\b"),
        ("🇳🇱", "🇳🇱|荷蘭|荷兰|阿姆斯特丹|amsterdam|\\bnl\\b"),
        ("🇨🇦", "🇨🇦|加拿大|多倫多|多伦多|溫哥華|温哥华|canada|\\bca\\b"),
        ("🇦🇺", "🇦🇺|澳洲|澳大利亞|澳大利亚|雪梨|悉尼|sydney|\\bau\\b"),
    ]
    for (flag, pat) in patterns {
        if l.range(of: pat, options: .regularExpression) != nil {
            return flag
        }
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

func tcpPingHost(_ host: String, port: Int, timeoutSec: Double = 2.5) -> Int64 {
    let start = DispatchTime.now().uptimeNanoseconds
    var hints = addrinfo()
    hints.ai_socktype = SOCK_STREAM
    hints.ai_family = AF_UNSPEC
    var res: UnsafeMutablePointer<addrinfo>?
    guard getaddrinfo(host, "\(port)", &hints, &res) == 0, let first = res else { return -1 }
    defer { freeaddrinfo(first) }

    var cur: UnsafeMutablePointer<addrinfo>? = first
    while let ai = cur {
        let fd = socket(ai.pointee.ai_family, ai.pointee.ai_socktype, ai.pointee.ai_protocol)
        if fd >= 0 {
            let flags = fcntl(fd, F_GETFL, 0)
            _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
            let cr = connect(fd, ai.pointee.ai_addr, ai.pointee.ai_addrlen)
            var ok = (cr == 0)
            if !ok && errno == EINPROGRESS {
                var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
                let pr = poll(&pfd, 1, Int32(timeoutSec * 1000))
                if pr > 0 {
                    var soErr: Int32 = 0
                    var len = socklen_t(MemoryLayout<Int32>.size)
                    getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &len)
                    ok = (soErr == 0)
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

// MARK: - macOS System Proxy Helper (honors Bettbox bypass domains in Rule mode)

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

    static func apply(enabled: Bool, port: Int, services: [String], bypassDomains: [String]) -> String? {
        for svc in services {
            if enabled {
                let r1 = runNetworkSetup(["-setsocksfirewallproxy", svc, "127.0.0.1", "\(port)"])
                _ = runNetworkSetup(["-setsocksfirewallproxystate", svc, "on"])
                _ = runNetworkSetup(["-setwebproxy", svc, "127.0.0.1", "\(port)"])
                _ = runNetworkSetup(["-setwebproxystate", svc, "on"])
                _ = runNetworkSetup(["-setsecurewebproxy", svc, "127.0.0.1", "\(port)"])
                _ = runNetworkSetup(["-setsecurewebproxystate", svc, "on"])
                let cleaned = bypassDomains
                    .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                    .filter { !$0.isEmpty }
                let args = ["-setproxybypassdomains", svc] + (cleaned.isEmpty ? ["127.0.0.1", "localhost", "[::1]"] : cleaned)
                _ = runNetworkSetup(args)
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
