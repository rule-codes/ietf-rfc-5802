extension IETF.RFC.`5802` {

    @frozen public struct Nonce: Sendable, Hashable {

        public let text: String

        public init(_ text: String) throws(IETF.RFC.`5802`.Error) {
            guard !text.isEmpty,
                text.utf8.allSatisfy({ (UInt8(ascii: "!")...UInt8(ascii: "~")).contains($0) && $0 != UInt8(ascii: ",") })
            else { throw .value("r") }
            self.text = text
        }
    }
}

extension IETF.RFC.`5802`.Nonce {

    public func extends(_ other: Self) -> Bool {
        text.utf8.count > other.text.utf8.count && text.utf8.starts(with: other.text.utf8)
    }
}
