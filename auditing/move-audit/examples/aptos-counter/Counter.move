module counter_demo::counter {
    use std::signer;

    struct Counter has key {
        value: u64,
    }

    public entry fun initialize(account: &signer) {
        move_to(account, Counter { value: 0 });
    }

    public entry fun increment(account: &signer) acquires Counter {
        let addr = signer::address_of(account);
        let state = borrow_global_mut<Counter>(addr);
        state.value = state.value + 1;
    }

    #[view]
    public fun current(account: address): u64 acquires Counter {
        borrow_global<Counter>(account).value
    }
}
