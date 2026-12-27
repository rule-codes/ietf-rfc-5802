internal import ASCII

extension IETF.RFC.`5802` {

    @frozen public struct Attribute: Hashable {

        public let name: Unicode.Scalar

        public let value: String

        public init(name: Unicode.Scalar, value: String) throws(IETF.RFC.`5802`.Error) {
            guard let byte = UInt8(exactly: name.value), ASCII.Classification.isLetter(byte) else { throw .attribute(name) }
            guard !value.isEmpty, !value.utf8.contains(UInt8(ascii: ",")) else { throw .value(name) }
            self.name = name
            self.value = value
        }
    }
}

extension IETF.RFC.`5802`.Attribute {

    public var text: String {
        String(name) + "=" + value
    }

    static func parse(_ field: Substring) throws(IETF.RFC.`5802`.Error) -> Self {
        let bytes = field.utf8
        guard let first = bytes.first else { throw .attribute(",") }
        let name = Unicode.Scalar(first)
        guard bytes.dropFirst().first == UInt8(ascii: "=") else { throw .attribute(name) }
        return try Self(name: name, value: String(Substring(bytes.dropFirst(2))))
    }

    static func parse(_ field: Substring, expecting name: Unicode.Scalar) throws(IETF.RFC.`5802`.Error) -> String {
        let attribute = try parse(field)
        guard attribute.name == name else {
            throw attribute.name == "m" ? .mandatoryExtension : .attribute(name)
        }
        return attribute.value
    }

    static func extensions(_ fields: IETF.RFC.`5802`.Message.Fields) throws(IETF.RFC.`5802`.Error) -> [Self] {
        var result: [Self] = []
        result.reserveCapacity(fields.underestimatedCount)
        for field in fields {
            let attribute = try parse(field)
            guard attribute.name != "m" else { throw .mandatoryExtension }
            result.append(attribute)
        }
        return result
    }
}
