extension IETF.RFC.`5802`.Message.Server {

    @frozen public enum Final: Sendable, Hashable {

        case verifier([UInt8])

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
        let fields = IETF.RFC.`5802`.Message.fields(text)
        let attribute = try IETF.RFC.`5802`.Attribute.parse(fields[0])
        _ = try IETF.RFC.`5802`.Attribute.extensions(fields[1...])
        switch attribute.name {
        case "v": self = .verifier(try IETF.RFC.`5802`.bytes(base64: attribute.value, attribute: "v"))
        case "e": self = .error(attribute.value)
        case "m": throw .mandatoryExtension
        default: throw .attribute("v")
        }
    }
}
