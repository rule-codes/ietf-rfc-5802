internal import Byte
internal import CPU
public import IETF_RFC_4013
internal import IETF_RFC_8018

extension IETF.RFC.`5802` {

    @frozen public struct Mechanism {

        public let name: String

        public let hmac: IETF.RFC.`2104`.HMAC

        public init(name: String, hmac: IETF.RFC.`2104`.HMAC) {
            self.name = name
            self.hmac = hmac
        }
    }
}

extension IETF.RFC.`5802`.Mechanism {

    public static let sha1 = Self(name: "SCRAM-SHA-1", hmac: IETF.RFC.`2104`.HMAC(.sha1))
}

extension IETF.RFC.`5802`.Mechanism {

    public func keys(
        password: IETF.RFC.`4013`.Prepared,
        salt: [UInt8],
        iterations: Cardinal
    ) throws(IETF.RFC.`5802`.Error) -> IETF.RFC.`5802`.Keys {
        let bytes = Array(password.value.utf8)
        CPU.Secret.mark(bytes.span.bytes)
        let salted: [UInt8]
        do throws(IETF.RFC.`8018`.Error) {
            salted = try IETF.RFC.`8018`.PBKDF2(hmac).key(
                from: bytes,
                salt: salt,
                iterations: iterations,
                length: Cardinal(hmac.hash.outputLength.magnitude)
            )
        } catch {
            switch error {
            case .iterations: throw .value("i")
            case .length, .hashOutputLength: throw .hash
            }
        }
        CPU.Secret.mark(salted.span.bytes)
        return IETF.RFC.`5802`.Keys(
            client: hmac.code(for: Array("Client Key".utf8), key: salted),
            server: hmac.code(for: Array("Server Key".utf8), key: salted)
        )
    }

    public func credential(
        password: IETF.RFC.`4013`.Prepared,
        salt: [UInt8],
        iterations: Cardinal
    ) throws(IETF.RFC.`5802`.Error) -> IETF.RFC.`5802`.Credential {
        let keys = try keys(password: password, salt: salt, iterations: iterations)
        CPU.Secret.mark(keys.client.span.bytes)
        CPU.Secret.mark(keys.server.span.bytes)
        return IETF.RFC.`5802`.Credential(
            salt: salt,
            iterations: iterations,
            stored: hmac.hash(keys.client),
            server: keys.server
        )
    }

    public func proof(for exchange: IETF.RFC.`5802`.Exchange, keys: IETF.RFC.`5802`.Keys) -> [UInt8] {
        CPU.Secret.mark(keys.client.span.bytes)
        let signature = hmac.code(for: exchange.message, key: hmac.hash(keys.client))
        let proof = zip(keys.client, signature).map { $0 ^ $1 }
        CPU.Secret.release(proof.span.bytes)
        return proof
    }

    public func signature(for exchange: IETF.RFC.`5802`.Exchange, server key: [UInt8]) -> [UInt8] {
        CPU.Secret.mark(key.span.bytes)
        return hmac.code(for: exchange.message, key: key)
    }
}

extension IETF.RFC.`5802`.Mechanism {

    public func final(
        after first: IETF.RFC.`5802`.Message.Client.First,
        _ server: IETF.RFC.`5802`.Message.Server.First,
        keys: IETF.RFC.`5802`.Keys,
        binding data: [UInt8] = []
    ) throws(IETF.RFC.`5802`.Error) -> IETF.RFC.`5802`.Message.Client.Final {
        guard server.nonce.extends(first.nonce) else { throw .nonce }
        let unproven = IETF.RFC.`5802`.Message.Client.Final(
            binding: Array(first.header.utf8) + data,
            nonce: server.nonce,
            proof: []
        )
        return IETF.RFC.`5802`.Message.Client.Final(
            binding: unproven.binding,
            nonce: unproven.nonce,
            proof: proof(for: IETF.RFC.`5802`.Exchange(first: first, server: server, final: unproven), keys: keys)
        )
    }

    public func verify(
        _ final: IETF.RFC.`5802`.Message.Server.Final,
        for exchange: IETF.RFC.`5802`.Exchange,
        keys: IETF.RFC.`5802`.Keys
    ) -> Bool {
        CPU.Secret.mark(keys.server.span.bytes)
        guard case .verifier(let received) = final else { return false }
        let accepted: UInt8 = received.matches(secret: signature(for: exchange, server: keys.server)) ? 1 : 0
        return CPU.Secret.release(accepted) == 1
    }
}

extension IETF.RFC.`5802`.Mechanism {

    public func verify(
        _ exchange: IETF.RFC.`5802`.Exchange,
        credential: IETF.RFC.`5802`.Credential,
        binding data: [UInt8] = []
    ) -> Bool {
        CPU.Secret.mark(credential.stored.span.bytes)
        guard exchange.server.nonce.extends(exchange.first.nonce),
            exchange.final.nonce == exchange.server.nonce,
            exchange.final.binding.matches(secret: Array(exchange.first.header.utf8) + data),
            exchange.final.proof.count == hmac.hash.outputLength
        else { return false }
        let signature = hmac.code(for: exchange.message, key: credential.stored)
        let client = zip(exchange.final.proof, signature).map { $0 ^ $1 }
        let accepted: UInt8 = hmac.hash(client).matches(secret: credential.stored) ? 1 : 0
        return CPU.Secret.release(accepted) == 1
    }

    public func final(
        for exchange: IETF.RFC.`5802`.Exchange,
        credential: IETF.RFC.`5802`.Credential
    ) -> IETF.RFC.`5802`.Message.Server.Final {
        CPU.Secret.mark(credential.server.span.bytes)
        let signature = signature(for: exchange, server: credential.server)
        CPU.Secret.release(signature.span.bytes)
        return .verifier(signature)
    }
}
