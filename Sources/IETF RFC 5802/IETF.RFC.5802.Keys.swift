public import Byte

extension IETF.RFC.`5802` {

    @frozen public struct Keys: Hashable {

        public let client: [Byte]

        public let server: [Byte]

        public init(client: [Byte], server: [Byte]) {
            self.client = client
            self.server = server
        }
    }
}
