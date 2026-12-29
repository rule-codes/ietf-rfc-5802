# ietf-rfc-5802

An independent implementation of IETF RFC 5802. Not affiliated with, endorsed by or certified by the IETF.

SCRAM, RFC 5802

Class: standard.

Licence: AGPL 3.0 only, or the [commercial licence](https://rule.codes/licence), from €2,000 a year.

## Install

- `.package(url: "https://github.com/rule-codes/ietf-rfc-5802", branch: "main")`
- `.product(name: "IETF RFC 5802", package: "ietf-rfc-5802")`

Module `Either` here has the same name as the one of pointfreeco/swift-prelude; to use both, write:

`.product(name: "Either", package: "swift-prelude", moduleAliases: ["Either": "PointFreeEither"])`

Module `Tagged` here has the same name as the one of pointfreeco/swift-tagged; to use both, write:

`.product(name: "Tagged", package: "swift-tagged", moduleAliases: ["Tagged": "PointFreeTagged"])`

## Products

- `IETF RFC 5802` (library)

## Platforms

- macOS 27
- iOS 27
- tvOS 27
- watchOS 27
- visionOS 27

## Interface

### IETF_RFC_5802

- `IETF.RFC.5802` (enum)
- `IETF.RFC.5802.Attribute` (struct)
- `IETF.RFC.5802.Binding` (enum)
- `IETF.RFC.5802.Credential` (struct)
- `IETF.RFC.5802.Error` (enum)
- `IETF.RFC.5802.Exchange` (struct)
- `IETF.RFC.5802.Keys` (struct)
- `IETF.RFC.5802.Mechanism` (struct)
- `IETF.RFC.5802.Message` (enum)
- `IETF.RFC.5802.Message.Client` (enum)
- `IETF.RFC.5802.Message.Client.Final` (struct)
- `IETF.RFC.5802.Message.Client.First` (struct)
- `IETF.RFC.5802.Message.Server` (enum)
- `IETF.RFC.5802.Message.Server.Final` (enum)
- `IETF.RFC.5802.Message.Server.First` (struct)
- `IETF.RFC.5802.Name` (struct)
- `IETF.RFC.5802.Nonce` (struct)
