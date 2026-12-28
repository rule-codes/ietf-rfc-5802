public import Byte

extension IETF.RFC.`5802` {

    @frozen public struct Exchange: Hashable {

        public let first: IETF.RFC.`5802`.Message.Client.First

        public let server: IETF.RFC.`5802`.Message.Server.First

        public let final: IETF.RFC.`5802`.Message.Client.Final

        public init(
            first: IETF.RFC.`5802`.Message.Client.First,
            server: IETF.RFC.`5802`.Message.Server.First,
            final: IETF.RFC.`5802`.Message.Client.Final
        ) {
            self.first = first
            self.server = server
            self.final = final
        }
    }
}

extension IETF.RFC.`5802`.Exchange {

    public var message: [Byte] {
        [Byte](utf8: first.bare + "," + server.text + "," + final.withoutProof)
    }
}
