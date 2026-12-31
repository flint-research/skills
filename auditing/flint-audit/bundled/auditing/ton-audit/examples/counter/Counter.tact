message(0x4e4f5401) SetCount {
    value: Int as uint32;
}

contract Counter {
    owner: Address;
    count: Int as uint32;

    init(owner: Address) {
        self.owner = owner;
        self.count = 0;
    }

    receive(msg: SetCount) {
        require(sender() == self.owner, "Only owner");
        self.count = msg.value;
    }

    get fun currentCount(): Int {
        return self.count;
    }
}
