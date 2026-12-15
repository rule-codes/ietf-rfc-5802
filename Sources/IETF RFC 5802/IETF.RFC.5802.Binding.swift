extension IETF.RFC.`5802` {

    @frozen public enum Binding: Sendable, Hashable {

        case unsupported

        case unadvertised

        case required(String)
    }
}

extension IETF.RFC.`5802`.Binding {

    public var text: String {
        switch self {
        case .unsupported: "n"
        case .unadvertised: "y"
        case .required(let name): "p=" + name
        }
    }

    init(text: Substring) throws(IETF.RFC.`5802`.Error) {
        switch text {
        case "n": self = .unsupported

        case "y": self = .unadvertised

        default:
            let name = text.utf8.dropFirst(2)
            guard text.hasPrefix("p="), !name.isEmpty,
                name.allSatisfy({
                    IETF.RFC.`5802`.letter($0) || IETF.RFC.`5802`.digit($0)
                        || $0 == UInt8(ascii: ".") || $0 == UInt8(ascii: "-")
                })
            else { throw .binding }
            self = .required(String(Substring(name)))
        }
    }
}
