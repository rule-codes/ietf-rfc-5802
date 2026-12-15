# ietf-rfc-5802

Use this package to run SCRAM, the Salted Challenge Response Authentication Mechanism of RFC 5802, as a client or as a server. Pick a mechanism, such as `IETF.RFC.`5802`.Mechanism.sha1` (SCRAM-SHA-1) or SCRAM-SHA-256 from ietf-rfc-7677. Read and write the four messages with `IETF.RFC.`5802`.Message.Client.First`, `Message.Server.First`, `Message.Client.Final` and `Message.Server.Final`.

A client derives its keys with `keys(password:salt:iterations:)`, makes its final message with `final(after:_:keys:)`, and checks the server's signature with `verify(_:for:keys:)`. A server stores a `IETF.RFC.`5802`.Credential` from `credential(password:salt:iterations:)`, checks the client's proof with `verify(_:credential:)`, and answers with `final(for:credential:)`.

## Laws

- The client and the server of the SCRAM-SHA-1 example in RFC 5802 section 5 produce its messages byte for byte.
- A message read and written again gives the same text, extensions included, so the AuthMessage of section 3 is the same on both sides.
- A user or authorization name escapes `,` as `=2C` and `=` as `=3D`. Any other `=` in a name is refused.
- The attribute `m` anywhere in a message fails, as section 5.1 requires. Other extensions are kept and ignored.
- An iteration count is a positive decimal number without leading zeros. Salt, channel binding and proof are strict Base64.
- The client refuses a server nonce that does not start with its own nonce and add to it. The server refuses a final message whose nonce is not its own, or whose channel binding is not the GS2 header followed by the channel binding data you give.
- Proofs and signatures are compared without stopping at the first difference.
- The password is used as the bytes you give. Prepare it with SASLprep before, as section 2.2 asks.
