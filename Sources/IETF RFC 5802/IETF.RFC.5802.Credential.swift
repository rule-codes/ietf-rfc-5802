public import Byte

extension IETF.RFC.`5802` {

    @frozen public struct Credential: Hashable {

        public let salt: [Byte]

        public let iterations: Cardinal

        public let stored: [Byte]

        public let server: [Byte]

        public init(salt: [Byte], iterations: Cardinal, stored: [Byte], server: [Byte]) {
            self.salt = salt
            self.iterations = iterations
            self.stored = stored
            self.server = server
        }
    }
}
