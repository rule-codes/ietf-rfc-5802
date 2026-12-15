extension IETF.RFC.`5802` {

    @frozen public struct Name: Sendable, Hashable {

        public let value: String

        public init(_ value: String) throws(IETF.RFC.`5802`.Error) {
            guard !value.isEmpty else { throw .value("n") }
            self.value = value
        }
    }
}

extension IETF.RFC.`5802`.Name {

    public var text: String {
        var result: [UInt8] = []
        result.reserveCapacity(value.utf8.count)
        for byte in value.utf8 {
            switch byte {
            case UInt8(ascii: ","): result += [UInt8(ascii: "="), UInt8(ascii: "2"), UInt8(ascii: "C")]
            case UInt8(ascii: "="): result += [UInt8(ascii: "="), UInt8(ascii: "3"), UInt8(ascii: "D")]
            default: result.append(byte)
            }
        }
        return String(decoding: result, as: UTF8.self)
    }

    init(text: String, attribute: Unicode.Scalar) throws(IETF.RFC.`5802`.Error) {
        var value: [UInt8] = []
        value.reserveCapacity(text.utf8.count)
        var bytes = text.utf8.makeIterator()
        while let byte = bytes.next() {
            guard byte == UInt8(ascii: "=") else {
                value.append(byte)
                continue
            }
            switch (bytes.next(), bytes.next()) {
            case (UInt8(ascii: "2"), UInt8(ascii: "C")): value.append(UInt8(ascii: ","))
            case (UInt8(ascii: "3"), UInt8(ascii: "D")): value.append(UInt8(ascii: "="))
            default: throw .value(attribute)
            }
        }
        try self.init(String(decoding: value, as: UTF8.self))
    }
}
