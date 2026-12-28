public import Byte

extension IETF.RFC.`5802`.Message.Client {

    @frozen public struct Final: Hashable {

        public let binding: [Byte]

        public let nonce: IETF.RFC.`5802`.Nonce

        public let extensions: [IETF.RFC.`5802`.Attribute]

        public let proof: [Byte]

        public init(
            binding: [Byte],
            nonce: IETF.RFC.`5802`.Nonce,
            extensions: [IETF.RFC.`5802`.Attribute] = [],
            proof: [Byte]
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
        var fields = IETF.RFC.`5802`.Message.Fields(Substring(text))
        guard let bound = fields.next(), let nonced = fields.next(), let rest = fields.rest else {
            throw .attribute("p")
        }
        let comma = rest.lastIndex(of: ",")
        let binding = try IETF.RFC.`5802`.bytes(
            base64: IETF.RFC.`5802`.Attribute.parse(bound, expecting: "c"),
            attribute: "c"
        )
        let nonce = try IETF.RFC.`5802`.Nonce(IETF.RFC.`5802`.Attribute.parse(nonced, expecting: "r"))
        let proof = try IETF.RFC.`5802`.bytes(
            base64: IETF.RFC.`5802`.Attribute.parse(comma.map { rest[rest.index(after: $0)...] } ?? rest, expecting: "p"),
            attribute: "p"
        )
        self.init(
            binding: binding,
            nonce: nonce,
            extensions: try IETF.RFC.`5802`.Attribute.extensions(
                IETF.RFC.`5802`.Message.Fields(comma.map { rest[..<$0] })
            ),
            proof: proof
        )
    }
}
