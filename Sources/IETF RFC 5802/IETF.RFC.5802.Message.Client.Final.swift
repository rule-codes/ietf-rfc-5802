extension IETF.RFC.`5802`.Message.Client {

    @frozen public struct Final: Sendable, Hashable {

        public let binding: [UInt8]

        public let nonce: IETF.RFC.`5802`.Nonce

        public let extensions: [IETF.RFC.`5802`.Attribute]

        public let proof: [UInt8]

        public init(
            binding: [UInt8],
            nonce: IETF.RFC.`5802`.Nonce,
            extensions: [IETF.RFC.`5802`.Attribute] = [],
            proof: [UInt8]
        ) {
            self.binding = binding
            self.nonce = nonce
            self.extensions = extensions
            self.proof = proof
        }
    }
}

extension IETF.RFC.`5802`.Message.Client.Final {

    public var withoutProof: String {
        IETF.RFC.`5802`.Message.joined(
            ["c=" + IETF.RFC.`5802`.base64(binding), "r=" + nonce.text],
            extensions
        )
    }

    public var text: String {
        withoutProof + ",p=" + IETF.RFC.`5802`.base64(proof)
    }

    public init(_ text: String) throws(IETF.RFC.`5802`.Error) {
        let fields = IETF.RFC.`5802`.Message.fields(text)
        guard fields.count >= 3 else { throw .attribute("p") }
        let binding = try IETF.RFC.`5802`.bytes(
            base64: IETF.RFC.`5802`.Attribute.parse(fields[0], expecting: "c"),
            attribute: "c"
        )
        let nonce = try IETF.RFC.`5802`.Nonce(IETF.RFC.`5802`.Attribute.parse(fields[1], expecting: "r"))
        let proof = try IETF.RFC.`5802`.bytes(
            base64: IETF.RFC.`5802`.Attribute.parse(fields[fields.endIndex - 1], expecting: "p"),
            attribute: "p"
        )
        self.init(
            binding: binding,
            nonce: nonce,
            extensions: try IETF.RFC.`5802`.Attribute.extensions(fields[2..<(fields.endIndex - 1)]),
            proof: proof
        )
    }
}
