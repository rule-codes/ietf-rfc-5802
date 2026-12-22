extension IETF.RFC.`5802`.Message {

    struct Fields {

        private(set) var rest: Substring?

        init(_ text: Substring?) {
            self.rest = text
        }
    }
}

extension IETF.RFC.`5802`.Message.Fields: Swift.Sequence, IteratorProtocol {

    var underestimatedCount: Int {
        rest.map { $0.count(where: { $0 == "," }) + 1 } ?? 0
    }

    mutating func next() -> Substring? {
        guard let text = rest else { return nil }
        guard let comma = text.firstIndex(of: ",") else {
            rest = nil
            return text
        }
        rest = text[text.index(after: comma)...]
        return text[..<comma]
    }
}
