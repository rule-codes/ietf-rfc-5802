extension IETF.RFC.`5802` {
    @frozen public enum Message {}
}

extension IETF.RFC.`5802`.Message {

    static func fields(_ text: String) -> [Substring] {
        text.split(separator: ",", omittingEmptySubsequences: false)
    }

    static func joined(_ fields: [String], _ extensions: [IETF.RFC.`5802`.Attribute]) -> String {
        (fields + extensions.map(\.text)).joined(separator: ",")
    }
}
