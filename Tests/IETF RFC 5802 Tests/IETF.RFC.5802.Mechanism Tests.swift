import IETF_RFC_5802
import Testing

enum `IETF.RFC.5802.Mechanism Tests` {}

extension `IETF.RFC.5802.Mechanism Tests` {
    @Suite struct Test {
        @Suite struct Unit {}
        @Suite struct `Edge Case` {}
    }
}

extension `IETF.RFC.5802.Mechanism Tests`.Test {

    static let first = "n,,n=user,r=fyko+d2lbbFgONRv9qkxdawL"

    static let server = "r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,s=QSXCR+Q6sek8bf92,i=4096"

    static let final = "c=biws,r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,p=v0X8v3Bz2T0CJGbJQyF0X+HI4Ts="

    static let verifier = "v=rmF9pqV8S7suAoZWja4dJRkFsKQ="

    static func exchange() throws -> IETF.RFC.`5802`.Exchange {
        try IETF.RFC.`5802`.Exchange(
            first: .init(first),
            server: .init(server),
            final: .init(final)
        )
    }
}

extension `IETF.RFC.5802.Mechanism Tests`.Test.Unit {

    typealias Test = `IETF.RFC.5802.Mechanism Tests`.Test

    @Test
    func `the client of RFC 5802 section 5 sends its final message`() throws {
        let mechanism = IETF.RFC.`5802`.Mechanism.sha1
        let first = try IETF.RFC.`5802`.Message.Client.First(Test.first)
        let server = try IETF.RFC.`5802`.Message.Server.First(Test.server)
        let keys = try mechanism.keys(password: try .init("pencil"), salt: server.salt, iterations: server.iterations)
        let final = try mechanism.final(after: first, server, keys: keys)
        #expect(final.text == Test.final)
        let exchange = IETF.RFC.`5802`.Exchange(first: first, server: server, final: final)
        #expect(mechanism.verify(try IETF.RFC.`5802`.Message.Server.Final(Test.verifier), for: exchange, keys: keys))
    }

    @Test
    func `the server of RFC 5802 section 5 accepts the proof and signs`() throws {
        let mechanism = IETF.RFC.`5802`.Mechanism.sha1
        let exchange = try Test.exchange()
        let credential = try mechanism.credential(
            password: try .init("pencil"),
            salt: exchange.server.salt,
            iterations: exchange.server.iterations
        )
        #expect(mechanism.verify(exchange, credential: credential))
        #expect(mechanism.final(for: exchange, credential: credential).text == Test.verifier)
    }

    @Test
    func `messages are written as they were read`() throws {
        #expect(try IETF.RFC.`5802`.Message.Client.First(Test.first).text == Test.first)
        #expect(try IETF.RFC.`5802`.Message.Server.First(Test.server).text == Test.server)
        #expect(try IETF.RFC.`5802`.Message.Client.Final(Test.final).text == Test.final)
        #expect(try IETF.RFC.`5802`.Message.Server.Final(Test.verifier).text == Test.verifier)
        #expect(try IETF.RFC.`5802`.Message.Server.Final("e=invalid-proof") == .error("invalid-proof"))
    }

    @Test
    func `a final message keeps the extensions that stand before its proof`() throws {
        let text = "c=biws,r=abc,x=1,y=2,p=AAAA"
        let final = try IETF.RFC.`5802`.Message.Client.Final(text)
        #expect(final.extensions.map(\.text) == ["x=1", "y=2"])
        #expect(final.proof == [0, 0, 0])
        #expect(final.text == text)
    }

    @Test
    func `a name escapes comma and equals sign`() throws {
        let first = try IETF.RFC.`5802`.Message.Client.First("p=tls-unique,a=ad=3Dmin,n=a=2Cb,r=abc,x=1")
        #expect(first.binding == .required("tls-unique"))
        #expect(first.authorization == (try IETF.RFC.`5802`.Name("ad=min")))
        #expect(first.user == (try IETF.RFC.`5802`.Name("a,b")))
        #expect(first.bare == "n=a=2Cb,r=abc,x=1")
        #expect(first.header == "p=tls-unique,a=ad=3Dmin,")
    }
}

extension `IETF.RFC.5802.Mechanism Tests`.Test.`Edge Case` {

    typealias Test = `IETF.RFC.5802.Mechanism Tests`.Test

    @Test
    func `the server refuses a wrong password`() throws {
        let mechanism = IETF.RFC.`5802`.Mechanism.sha1
        let exchange = try Test.exchange()
        let credential = try mechanism.credential(
            password: try .init("pencils"),
            salt: exchange.server.salt,
            iterations: exchange.server.iterations
        )
        #expect(!mechanism.verify(exchange, credential: credential))
    }

    @Test
    func `the server refuses a binding other than the header`() throws {
        let mechanism = IETF.RFC.`5802`.Mechanism.sha1
        let exchange = try Test.exchange()
        let credential = try mechanism.credential(
            password: try .init("pencil"),
            salt: exchange.server.salt,
            iterations: exchange.server.iterations
        )
        #expect(!mechanism.verify(exchange, credential: credential, binding: [1]))
    }

    @Test
    func `the client refuses a server nonce that does not extend its own`() throws {
        let mechanism = IETF.RFC.`5802`.Mechanism.sha1
        let first = try IETF.RFC.`5802`.Message.Client.First(Test.first)
        let server = try IETF.RFC.`5802`.Message.Server.First("r=other,s=QSXCR+Q6sek8bf92,i=1")
        let keys = try mechanism.keys(password: try .init("pencil"), salt: server.salt, iterations: server.iterations)
        #expect(throws: IETF.RFC.`5802`.Error.nonce) { try mechanism.final(after: first, server, keys: keys) }
    }

    @Test
    func `a credential of no iterations is refused`() {
        #expect(throws: IETF.RFC.`5802`.Error.value("i")) {
            try IETF.RFC.`5802`.Mechanism.sha1.credential(password: .init("pencil"), salt: [1], iterations: 0)
        }
    }

    @Test
    func `a hash that gives fewer bytes than it states makes no keys`() throws {
        let hash = try IETF.RFC.`2104`.Hash(blockLength: 64, outputLength: 20) { _ in [UInt8](repeating: 0, count: 16) }
        let mechanism = IETF.RFC.`5802`.Mechanism(name: "SCRAM-SHORT", hmac: .init(hash))
        #expect(throws: IETF.RFC.`5802`.Error.hash) {
            try mechanism.keys(password: .init("pencil"), salt: [1], iterations: 1)
        }
    }

    @Test
    func `a mandatory extension fails`() {
        #expect(throws: IETF.RFC.`5802`.Error.mandatoryExtension) {
            try IETF.RFC.`5802`.Message.Client.First("n,,m=x,n=user,r=abc")
        }
        #expect(throws: IETF.RFC.`5802`.Error.mandatoryExtension) {
            try IETF.RFC.`5802`.Message.Server.First("r=abc,s=QSXCR+Q6sek8bf92,i=1,m=x")
        }
    }

    @Test
    func `malformed values fail`() {
        #expect(throws: IETF.RFC.`5802`.Error.value("i")) {
            try IETF.RFC.`5802`.Message.Server.First("r=abc,s=QSXCR+Q6sek8bf92,i=04096")
        }
        #expect(throws: IETF.RFC.`5802`.Error.value("i")) {
            try IETF.RFC.`5802`.Message.Server.First("r=abc,s=QSXCR+Q6sek8bf92,i=0")
        }
        #expect(throws: IETF.RFC.`5802`.Error.value("n")) {
            try IETF.RFC.`5802`.Message.Client.First("n,,n=a=2Xb,r=abc")
        }
        #expect(throws: IETF.RFC.`5802`.Error.binding) {
            try IETF.RFC.`5802`.Message.Client.First("q,,n=user,r=abc")
        }
    }
}

extension `IETF.RFC.5802.Mechanism Tests`.Test.Unit {

    static func proof(_ password: String) throws -> [UInt8] {
        let mechanism = IETF.RFC.`5802`.Mechanism.sha1
        let exchange = try Test.exchange()
        let keys = try mechanism.keys(
            password: try .init(password),
            salt: exchange.server.salt,
            iterations: exchange.server.iterations
        )
        return mechanism.proof(for: exchange, keys: keys)
    }

    @Test
    func `a password with a soft hyphen gives the proof of the password without it`() throws {
        #expect(try Self.proof("I\u{00AD}X") == Self.proof("IX"))
    }

    @Test
    func `SASLprep folds compatibility forms of the password`() throws {
        #expect(try Self.proof("\u{2168}") == Self.proof("IX"))
        #expect(try Self.proof("p\u{00E5}ss") == Self.proof("pa\u{030A}ss"))
    }
}

extension `IETF.RFC.5802.Mechanism Tests`.Test.`Edge Case` {

    @Test
    func `a password SASLprep prohibits is refused`() {
        #expect(throws: IETF.RFC.`3454`.Error.prohibited("\u{0007}")) {
            try IETF.RFC.`4013`.Prepared("pass\u{0007}")
        }
    }
}
