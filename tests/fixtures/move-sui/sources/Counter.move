module counter_demo::counter;

use sui::object::{Self, UID};
use sui::transfer;
use sui::tx_context::TxContext;

public struct Counter has key {
    id: UID,
    value: u64,
}

public struct AdminCap has key, store {
    id: UID,
}

fun init(ctx: &mut TxContext) {
    let admin = AdminCap { id: object::new(ctx) };
    transfer::transfer(admin, ctx.sender());
}

public entry fun set_value(_cap: &AdminCap, state: &mut Counter, value: u64) {
    state.value = value;
}
