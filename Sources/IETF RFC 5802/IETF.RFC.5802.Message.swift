extension IETF.RFC.`5802` {
    public enum Message {}
}

extension IETF.RFC.`5802`.Message {

    static func joined(_ fields: [String], _ extensions: [IETF.RFC.`5802`.Attribute]) -> String {
        (fields + extensions.map { $0.text }).joined(separator: ",")
    }
}
