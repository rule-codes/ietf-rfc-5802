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
        let keys = mechanism.keys(password: Array("pencil".utf8), salt: server.salt, iterations: server.iterations)
        let final = try mechanism.final(after: first, server, keys: keys)
        #expect(final.text == Test.final)
        let exchange = IETF.RFC.`5802`.Exchange(first: first, server: server, final: final)
        #expect(mechanism.verify(try IETF.RFC.`5802`.Message.Server.Final(Test.verifier), for: exchange, keys: keys))
    }

    @Test
    func `the server of RFC 5802 section 5 accepts the proof and signs`() throws {
        let mechanism = IETF.RFC.`5802`.Mechanism.sha1
        let exchange = try Test.exchange()
        let credential = mechanism.credential(
            password: Array("pencil".utf8),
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
        let credential = mechanism.credential(
            password: Array("pencils".utf8),
            salt: exchange.server.salt,
            iterations: exchange.server.iterations
        )
        #expect(!mechanism.verify(exchange, credential: credential))
    }

    @Test
    func `the server refuses a binding other than the header`() throws {
        let mechanism = IETF.RFC.`5802`.Mechanism.sha1
        let exchange = try Test.exchange()
        let credential = mechanism.credential(
            password: Array("pencil".utf8),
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
        let keys = mechanism.keys(password: [], salt: server.salt, iterations: server.iterations)
        #expect(throws: IETF.RFC.`5802`.Error.nonce) { try mechanism.final(after: first, server, keys: keys) }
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
