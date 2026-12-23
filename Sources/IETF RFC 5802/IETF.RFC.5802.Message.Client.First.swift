extension IETF.RFC.`5802`.Message.Client {

    @frozen public struct First: Hashable {

        public let binding: IETF.RFC.`5802`.Binding

        public let authorization: IETF.RFC.`5802`.Name?

        public let user: IETF.RFC.`5802`.Name

        public let nonce: IETF.RFC.`5802`.Nonce

        public let extensions: [IETF.RFC.`5802`.Attribute]

        public init(
            binding: IETF.RFC.`5802`.Binding = .unsupported,
            authorization: IETF.RFC.`5802`.Name? = nil,
            user: IETF.RFC.`5802`.Name,
            nonce: IETF.RFC.`5802`.Nonce,
            extensions: [IETF.RFC.`5802`.Attribute] = []
        ) {
            self.binding = binding
            self.authorization = authorization
            self.user = user
            self.nonce = nonce
            self.extensions = extensions
        }
    }
}

extension IETF.RFC.`5802`.Message.Client.First {

    public var header: String {
        binding.text + "," + (authorization.map { "a=" + $0.text } ?? "") + ","
    }

    public var bare: String {
        IETF.RFC.`5802`.Message.joined(["n=" + user.text, "r=" + nonce.text], extensions)
    }

    public var text: String {
        header + bare
    }

    public init(_ text: String) throws(IETF.RFC.`5802`.Error) {
        var fields = IETF.RFC.`5802`.Message.Fields(Substring(text))
        guard let bound = fields.next(), let authorized = fields.next(), let named = fields.next(),
            let nonced = fields.next()
        else { throw .attribute("n") }
        let binding = try IETF.RFC.`5802`.Binding(text: bound)
        let authorization: IETF.RFC.`5802`.Name? =
            authorized.isEmpty
            ? nil
            : try IETF.RFC.`5802`.Name(
                text: IETF.RFC.`5802`.Attribute.parse(authorized, expecting: "a"),
                attribute: "a"
            )
        let user = try IETF.RFC.`5802`.Name(
            text: IETF.RFC.`5802`.Attribute.parse(named, expecting: "n"),
            attribute: "n"
        )
        let nonce = try IETF.RFC.`5802`.Nonce(IETF.RFC.`5802`.Attribute.parse(nonced, expecting: "r"))
        self.init(
            binding: binding,
            authorization: authorization,
            user: user,
            nonce: nonce,
            extensions: try IETF.RFC.`5802`.Attribute.extensions(fields)
        )
    }
}
