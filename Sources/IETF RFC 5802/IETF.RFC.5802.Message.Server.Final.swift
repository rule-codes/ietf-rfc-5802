public import Byte

extension IETF.RFC.`5802`.Message.Server {

    @frozen public enum Final: Hashable {

        case verifier([Byte])

        case error(String)
    }
}

extension IETF.RFC.`5802`.Message.Server.Final {

    public var text: String {
        switch self {
        case .verifier(let signature): "v=" + IETF.RFC.`5802`.base64(signature)
        case .error(let value): "e=" + value
        }
    }

    public init(_ text: String) throws(IETF.RFC.`5802`.Error) {
        let comma = text.firstIndex(of: ",")
        let attribute = try IETF.RFC.`5802`.Attribute.parse(comma.map { text[..<$0] } ?? text[...])
        _ = try IETF.RFC.`5802`.Attribute.extensions(
            IETF.RFC.`5802`.Message.Fields(comma.map { text[text.index(after: $0)...] })
        )
        switch attribute.name {
        case "v": self = .verifier(try IETF.RFC.`5802`.bytes(base64: attribute.value, attribute: "v"))
        case "e": self = .error(attribute.value)
        case "m": throw .mandatoryExtension
        default: throw .attribute("v")
        }
    }
}
