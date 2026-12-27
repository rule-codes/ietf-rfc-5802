internal import Byte
public import IETF_RFC
internal import IETF_RFC_4648

extension IETF.RFC {
    public enum `5802` {}
}

extension IETF.RFC.`5802` {

    static func base64(_ bytes: [UInt8]) -> String {
        bytes.map(Byte.init(bitPattern:)).base64.encoded()
    }

    static func bytes(base64 text: String, attribute: Unicode.Scalar) throws(IETF.RFC.`5802`.Error) -> [UInt8] {
        guard let bytes = [Byte](base64Encoded: text, strictness: .strict) else { throw .value(attribute) }
        return [UInt8](bitPatterns: bytes)
    }
}
