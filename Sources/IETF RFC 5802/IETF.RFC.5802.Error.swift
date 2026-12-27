extension IETF.RFC.`5802` {

    public enum Error: Swift.Error, Equatable {

        case attribute(Unicode.Scalar)

        case value(Unicode.Scalar)

        case binding

        case mandatoryExtension

        case nonce

        case hash
    }
}

extension IETF.RFC.`5802`.Error: Swift.Hashable {}
