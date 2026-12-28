import Byte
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
        #expect(final.proof == [Byte](bitPatterns: [0, 0, 0]))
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
        #expect(!mechanism.verify(exchange, credential: credential, binding: [Byte(bitPattern: 1)]))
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
            try IETF.RFC.`5802`.Mechanism.sha1.credential(password: .init("pencil"), salt: [Byte(bitPattern: 1)], iterations: 0)
        }
    }

    @Test
    func `a hash that gives fewer bytes than it states makes no keys`() throws {
        let hash = try IETF.RFC.`2104`.Hash(blockLength: 64, outputLength: 20) { _ in [UInt8](repeating: 0, count: 16) }
        let mechanism = IETF.RFC.`5802`.Mechanism(name: "SCRAM-SHORT", hmac: .init(hash))
        #expect(throws: IETF.RFC.`5802`.Error.hash) {
            try mechanism.keys(password: .init("pencil"), salt: [Byte(bitPattern: 1)], iterations: 1)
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

    static func proof(_ password: String) throws -> [Byte] {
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

extension `IETF.RFC.5802.Mechanism Tests`.Test.Unit {

    @Test
    func `the signed message joins the three messages without the header and the proof`() throws {
        #expect(
            try String(decoding: Test.exchange().message, as: UTF8.self)
                == "n=user,r=fyko+d2lbbFgONRv9qkxdawL,\(Test.server),c=biws,r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j"
        )
    }

    @Test
    func `the binding of the channel follows the header and is verified`() throws {
        let mechanism = IETF.RFC.`5802`.Mechanism.sha1
        let first = try IETF.RFC.`5802`.Message.Client.First("p=tls-unique,,n=user,r=abc")
        let server = try IETF.RFC.`5802`.Message.Server.First("r=abcdef,s=AAAA,i=1")
        let keys = try mechanism.keys(password: .init("pencil"), salt: server.salt, iterations: server.iterations)
        let credential = try mechanism.credential(
            password: .init("pencil"),
            salt: server.salt,
            iterations: server.iterations
        )
        let final = try mechanism.final(after: first, server, keys: keys, binding: [Byte](bitPatterns: [1, 2]))
        #expect(final.binding == [Byte](utf8: "p=tls-unique,,") + [Byte](bitPatterns: [1, 2]))
        let exchange = IETF.RFC.`5802`.Exchange(first: first, server: server, final: final)
        #expect(mechanism.verify(exchange, credential: credential, binding: [Byte](bitPatterns: [1, 2])))
        #expect(!mechanism.verify(exchange, credential: credential, binding: [Byte](bitPatterns: [1, 3])))
        #expect(!mechanism.verify(exchange, credential: credential))
    }
}

extension `IETF.RFC.5802.Mechanism Tests`.Test.`Edge Case` {

    @Test
    func `the client refuses an error and a signature that is not the server's`() throws {
        let mechanism = IETF.RFC.`5802`.Mechanism.sha1
        let exchange = try Test.exchange()
        let keys = try mechanism.keys(
            password: .init("pencil"),
            salt: exchange.server.salt,
            iterations: exchange.server.iterations
        )
        let signature = mechanism.signature(for: exchange, server: keys.server)
        #expect(mechanism.verify(.verifier(signature), for: exchange, keys: keys))
        #expect(!mechanism.verify(.error("other-error"), for: exchange, keys: keys))
        #expect(!mechanism.verify(.verifier(signature.dropLast()), for: exchange, keys: keys))
        #expect(!mechanism.verify(.verifier(signature.dropLast() + [Byte(bitPattern: signature[19].bitPattern ^ 1)]), for: exchange, keys: keys))
    }

    @Test
    func `the server refuses a proof of another length`() throws {
        let mechanism = IETF.RFC.`5802`.Mechanism.sha1
        let exchange = try Test.exchange()
        let credential = try mechanism.credential(
            password: .init("pencil"),
            salt: exchange.server.salt,
            iterations: exchange.server.iterations
        )
        let proofs: [[Byte]] = [[], exchange.final.proof.dropLast(), exchange.final.proof + [Byte(bitPattern: 0)]]
        for proof in proofs {
            let final = IETF.RFC.`5802`.Message.Client.Final(
                binding: exchange.final.binding,
                nonce: exchange.final.nonce,
                proof: proof
            )
            let changed = IETF.RFC.`5802`.Exchange(first: exchange.first, server: exchange.server, final: final)
            #expect(!mechanism.verify(changed, credential: credential))
        }
    }

    @Test(arguments: [("abc", "abc"), ("xyzdef", "xyzdef"), ("abcdef", "abcxyz")])
    func `the server refuses a nonce that is not its own extension of the client's`(
        _ server: String,
        _ final: String
    ) throws {
        let mechanism = IETF.RFC.`5802`.Mechanism.sha1
        let first = try IETF.RFC.`5802`.Message.Client.First("n,,n=user,r=abc")
        let answer = try IETF.RFC.`5802`.Message.Server.First("r=\(server),s=AAAA,i=1")
        let keys = try mechanism.keys(password: .init("pencil"), salt: answer.salt, iterations: 1)
        let credential = try mechanism.credential(password: .init("pencil"), salt: answer.salt, iterations: 1)
        let unproven = IETF.RFC.`5802`.Message.Client.Final(
            binding: [Byte](utf8: first.header),
            nonce: try .init(final),
            proof: []
        )
        let proof = mechanism.proof(for: .init(first: first, server: answer, final: unproven), keys: keys)
        let exchange = IETF.RFC.`5802`.Exchange(
            first: first,
            server: answer,
            final: .init(binding: unproven.binding, nonce: unproven.nonce, proof: proof)
        )
        #expect(!mechanism.verify(exchange, credential: credential))
    }
}
