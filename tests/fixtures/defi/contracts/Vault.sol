// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IPriceFeed {
    function latestRoundData() external view returns (uint80, int256, uint256, uint256, uint80);
}

contract Vault {
    IPriceFeed public feed;
    mapping(address => uint256) public collateral;

    constructor(IPriceFeed feed_) {
        feed = feed_;
    }

    function setFeed(IPriceFeed next) external {
        feed = next;
    }

    function value(address user) external view returns (uint256) {
        (, int256 price,,,) = feed.latestRoundData();
        return collateral[user] * uint256(price) / 1e8;
    }
}
