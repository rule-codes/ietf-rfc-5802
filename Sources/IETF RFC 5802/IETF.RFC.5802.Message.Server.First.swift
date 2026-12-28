internal import ASCII
public import Byte

extension IETF.RFC.`5802`.Message.Server {

    @frozen public struct First: Hashable {

        public let nonce: IETF.RFC.`5802`.Nonce

        public let salt: [Byte]

        public let iterations: Cardinal

        public let extensions: [IETF.RFC.`5802`.Attribute]

        public init(
            nonce: IETF.RFC.`5802`.Nonce,
            salt: [Byte],
            iterations: Cardinal,
            extensions: [IETF.RFC.`5802`.Attribute] = []
        ) throws(IETF.RFC.`5802`.Error) {
            guard !salt.isEmpty else { throw .value("s") }
            guard iterations > .zero else { throw .value("i") }
            self.nonce = nonce
            self.salt = salt
            self.iterations = iterations
            self.extensions = extensions
        }
    }
}

extension IETF.RFC.`5802`.Message.Server.First {

    public var text: String {
        IETF.RFC.`5802`.Message.joined(
            [
                "r=" + nonce.text,
                "s=" + IETF.RFC.`5802`.base64(salt),
                "i=" + String(UInt(iterations)),
            ],
            extensions
        )
    }

    public init(_ text: String) throws(IETF.RFC.`5802`.Error) {
        var fields = IETF.RFC.`5802`.Message.Fields(Substring(text))
        guard let nonced = fields.next(), let salted = fields.next(), let counted = fields.next() else {
            throw .attribute("i")
        }
        let nonce = try IETF.RFC.`5802`.Nonce(IETF.RFC.`5802`.Attribute.parse(nonced, expecting: "r"))
        let salt = try IETF.RFC.`5802`.bytes(
            base64: IETF.RFC.`5802`.Attribute.parse(salted, expecting: "s"),
            attribute: "s"
        )
        let count = try IETF.RFC.`5802`.Attribute.parse(counted, expecting: "i")
        guard count.utf8.first != UInt8(ascii: "0"), count.utf8.allSatisfy(ASCII.Classification.isDigit),
            let iterations = UInt(count)
        else { throw .value("i") }
        try self.init(
            nonce: nonce,
            salt: salt,
            iterations: Cardinal(iterations),
            extensions: IETF.RFC.`5802`.Attribute.extensions(fields)
        )
    }
}
