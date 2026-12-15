extension IETF.RFC.`5802` {

    @frozen public struct Credential: Sendable, Hashable {

        public let salt: [UInt8]

        public let iterations: Cardinal

        public let stored: [UInt8]

        public let server: [UInt8]

        public init(salt: [UInt8], iterations: Cardinal, stored: [UInt8], server: [UInt8]) {
            self.salt = salt
            self.iterations = iterations
            self.stored = stored
            self.server = server
        }
    }
}
