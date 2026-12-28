import Byte
import IETF_RFC_5802
import Testing

@Suite
struct `IETF.RFC.5802.Message Tests` {

    typealias Client = IETF.RFC.`5802`.Message.Client

    typealias Server = IETF.RFC.`5802`.Message.Server

    @Test(arguments: ["A", "Z", "a", "z"] as [Unicode.Scalar])
    func `an attribute is named by an ASCII letter`(_ name: Unicode.Scalar) throws {
        #expect(try IETF.RFC.`5802`.Attribute(name: name, value: "1").text == "\(name)=1")
    }

    @Test(arguments: ["@", "[", "`", "{", "0", ",", "\u{E9}", "\u{141}", "\u{1F600}"] as [Unicode.Scalar])
    func `an attribute with any other name is refused`(_ name: Unicode.Scalar) {
        #expect(throws: IETF.RFC.`5802`.Error.attribute(name)) { try IETF.RFC.`5802`.Attribute(name: name, value: "1") }
    }

    @Test(arguments: ["", ",", "a,b"])
    func `an attribute whose value is empty or holds a comma is refused`(_ value: String) {
        #expect(throws: IETF.RFC.`5802`.Error.value("x")) { try IETF.RFC.`5802`.Attribute(name: "x", value: value) }
    }

    @Test(arguments: [
        ("n,,n=user,r=abc", IETF.RFC.`5802`.Binding.unsupported),
        ("y,,n=user,r=abc", .unadvertised),
        ("p=tls-server-end-point,,n=user,r=abc", .required("tls-server-end-point")),
        ("p=aZ09.-,,n=user,r=abc", .required("aZ09.-")),
    ])
    func `each channel binding flag reads and writes back`(_ text: String, _ binding: IETF.RFC.`5802`.Binding) throws {
        let first = try Client.First(text)
        #expect(first.binding == binding)
        #expect(first.text == text)
    }

    @Test(arguments: ["", "p=", "p", "x=tls", "p=tls_unique", "p=tls unique", "nn"])
    func `a channel binding flag without its form is refused`(_ flag: String) {
        #expect(throws: IETF.RFC.`5802`.Error.binding) { try Client.First(flag + ",,n=user,r=abc") }
    }

    @Test(arguments: [
        ("n,,n=user", IETF.RFC.`5802`.Error.attribute("n")),
        ("n,,,r=abc", .attribute(",")),
        ("n,,n,r=abc", .attribute("n")),
        ("n,,x=user,r=abc", .attribute("n")),
        ("n,b=admin,n=user,r=abc", .attribute("a")),
        ("n,a==2X,n=user,r=abc", .value("a")),
        ("n,,n=a=2,r=abc", .value("n")),
        ("n,,n=a=3C,r=abc", .value("n")),
        ("n,,n=user,r=", .value("r")),
        ("n,,n=user,r=abc,", .attribute(",")),
        ("n,,n=user,r=abc,m=x", .mandatoryExtension),
    ])
    func `a first message of the client without its form is refused`(_ text: String, _ failure: IETF.RFC.`5802`.Error) {
        #expect(throws: failure) { try Client.First(text) }
    }

    @Test(arguments: [
        ("r=abc,s=AAAA", IETF.RFC.`5802`.Error.attribute("i")),
        ("s=AAAA,r=abc,i=1", .attribute("r")),
        ("r=abc,s=A,i=1", .value("s")),
        ("r=abc,s=AAAA,i=+1", .value("i")),
        ("r=abc,s=AAAA,i=1x", .value("i")),
        ("r=abc,s=AAAA,i=99999999999999999999999999", .value("i")),
    ])
    func `a first message of the server without its form is refused`(_ text: String, _ failure: IETF.RFC.`5802`.Error) {
        #expect(throws: failure) { try Server.First(text) }
    }

    @Test
    func `a first message of the server needs a salt and an iteration`() throws {
        let nonce = try IETF.RFC.`5802`.Nonce("abc")
        #expect(throws: IETF.RFC.`5802`.Error.value("s")) { try Server.First(nonce: nonce, salt: [], iterations: 1) }
        #expect(throws: IETF.RFC.`5802`.Error.value("i")) { try Server.First(nonce: nonce, salt: [Byte(bitPattern: 0)], iterations: 0) }
        #expect(try Server.First(nonce: nonce, salt: [Byte](bitPatterns: [0, 0, 0]), iterations: 1).text == "r=abc,s=AAAA,i=1")
    }

    @Test(arguments: [
        ("c=biws,r=abc", IETF.RFC.`5802`.Error.attribute("p")),
        ("c=biws,p=AAAA,r=abc", .attribute("r")),
        ("c=biws,r=abc,x=1", .attribute("p")),
        ("c=!,r=abc,p=AAAA", .value("c")),
        ("c=biws,r=abc,p=!", .value("p")),
        ("c=biws,r=abc,m=x,p=AAAA", .mandatoryExtension),
    ])
    func `a final message of the client without its form is refused`(_ text: String, _ failure: IETF.RFC.`5802`.Error) {
        #expect(throws: failure) { try Client.Final(text) }
    }

    @Test(arguments: [
        ("", IETF.RFC.`5802`.Error.attribute(",")),
        ("m=x", .mandatoryExtension),
        ("x=1", .attribute("v")),
        ("v=!", .value("v")),
        ("v=AAAA,m=x", .mandatoryExtension),
    ])
    func `a final message of the server without its form is refused`(_ text: String, _ failure: IETF.RFC.`5802`.Error) {
        #expect(throws: failure) { try Server.Final(text) }
    }

    @Test
    func `a final message of the server may carry extensions after its verifier`() throws {
        #expect(try Server.Final("v=AAAA,x=1,y=2") == .verifier([Byte](bitPatterns: [0, 0, 0])))
    }

    @Test
    func `a final message of the server states its error`() {
        #expect(Server.Final.error("unknown-user").text == "e=unknown-user")
    }

    @Test
    func `a name is not empty`() {
        #expect(throws: IETF.RFC.`5802`.Error.value("n")) { try IETF.RFC.`5802`.Name("") }
    }

    @Test(arguments: ["", "a,b", "a b", "a\u{7F}", "\u{E9}"])
    func `a nonce holds only visible ASCII without a comma`(_ text: String) throws {
        #expect(throws: IETF.RFC.`5802`.Error.value("r")) { try IETF.RFC.`5802`.Nonce(text) }
        #expect(try IETF.RFC.`5802`.Nonce("!+-~").text == "!+-~")
    }

    @Test
    func `a nonce extends another only when it goes on after it`() throws {
        let nonce = try IETF.RFC.`5802`.Nonce("abc")
        #expect(try IETF.RFC.`5802`.Nonce("abcd").extends(nonce))
        #expect(!nonce.extends(nonce))
        #expect(!(try IETF.RFC.`5802`.Nonce("abdd").extends(nonce)))
    }
}
