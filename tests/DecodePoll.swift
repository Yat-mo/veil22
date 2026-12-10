import Foundation

// Compile alongside clients/macos/ThemeAndModels.swift: no personal settings,
// keychain, proxy helper, or GUI lifecycle is initialized.
@main struct DecodePoll {
    struct Pair: Decodable { let status: EngineStatus; let history: ConnectionsReply }
    static func main() throws {
        let pair = try JSONDecoder().decode(Pair.self, from: FileHandle.standardInput.readDataToEndOfFile())
        let ids = pair.history.items.map(\.id)
        guard pair.status.custom_rule_count == 1000, pair.status.rx_bytes > 0,
              !ids.isEmpty, ids == ids.sorted(by: >) else {
            throw NSError(domain: "Veil22PollSmoke", code: 1)
        }
    }
}
