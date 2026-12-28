internal import Byte
public import IETF_RFC
internal import IETF_RFC_4648

extension IETF.RFC {
    public enum `5802` {}
}

extension IETF.RFC.`5802` {

    static func base64(_ bytes: [Byte]) -> String {
        bytes.base64.encoded()
    }

    static func bytes(base64 text: String, attribute: Unicode.Scalar) throws(IETF.RFC.`5802`.Error) -> [Byte] {
        guard let bytes = [Byte](base64Encoded: text, strictness: .strict) else { throw .value(attribute) }
        return bytes
    }
}
