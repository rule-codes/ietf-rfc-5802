internal import Byte
internal import IETF_RFC_2104

extension IETF.RFC.`2104`.HMAC {

    func code(for message: [Byte], key: [Byte]) -> [Byte] {
        [Byte](bitPatterns: code(for: [UInt8](bitPatterns: message), key: [UInt8](bitPatterns: key)))
    }

    func hash(of bytes: [Byte]) -> [Byte] {
        [Byte](bitPatterns: hash([UInt8](bitPatterns: bytes)))
    }
}
