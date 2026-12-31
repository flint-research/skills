// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Registry {
    address public admin;
    mapping(bytes32 => address) public entries;

    constructor() {
        admin = msg.sender;
    }

    function setAdmin(address next) external {
        admin = next;
    }

    function register(bytes32 key, address value) external {
        require(msg.sender == admin, "admin");
        entries[key] = value;
    }
}
