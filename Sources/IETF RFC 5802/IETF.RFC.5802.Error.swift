extension IETF.RFC.`5802` {

    public enum Error: Swift.Error, Sendable, Equatable {

        case attribute(Unicode.Scalar)

        case value(Unicode.Scalar)

        case binding

        case mandatoryExtension

        case nonce
    }
}
