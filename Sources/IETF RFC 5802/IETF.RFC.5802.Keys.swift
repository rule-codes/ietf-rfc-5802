extension IETF.RFC.`5802` {

    @frozen public struct Keys: Sendable, Hashable {

        public let client: [UInt8]

        public let server: [UInt8]

        public init(client: [UInt8], server: [UInt8]) {
            self.client = client
            self.server = server
        }
    }
}
