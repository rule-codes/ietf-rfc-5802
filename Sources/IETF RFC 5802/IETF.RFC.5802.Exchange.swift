extension IETF.RFC.`5802` {

    @frozen public struct Exchange: Sendable, Hashable {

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

    public var message: [UInt8] {
        Array((first.bare + "," + server.text + "," + final.withoutProof).utf8)
    }

    static func equal(_ lhs: [UInt8], _ rhs: [UInt8]) -> Bool {
        guard lhs.count == rhs.count else { return false }
        var difference: UInt8 = 0
        for index in lhs.indices {
            difference |= lhs[index] ^ rhs[index]
        }
        return difference == 0
    }
}
