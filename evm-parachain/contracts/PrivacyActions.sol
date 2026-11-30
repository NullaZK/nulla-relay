// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

interface IPrivacyActionVerifier {
    function consume(uint32 sourcePara, bytes16 grantId, bytes32 actionHash) external returns (bool);
}

abstract contract PrivacyAction {
    IPrivacyActionVerifier public immutable verifier;

    constructor(IPrivacyActionVerifier verifier_) {
        require(address(verifier_) == address(0x402) || address(verifier_).code.length > 0, "verifier has no code");
        verifier = verifier_;
    }

    function actionHash(bytes4 action, bytes32 payloadHash) public view returns (bytes32) {
        return keccak256(abi.encode(block.chainid, address(this), action, payloadHash));
    }

    function consume(uint32 sourcePara, bytes16 grantId, bytes32 hash) internal {
        (bool ok, bytes memory result) = address(verifier).call(
            abi.encodeCall(IPrivacyActionVerifier.consume, (sourcePara, grantId, hash))
        );
        require(ok && result.length == 32 && abi.decode(result, (bool)), "grant rejected");
    }
}

contract PrivacyBoard is PrivacyAction {
    uint256 public constant MAX_MESSAGE_BYTES = 256;

    event MessagePosted(uint32 indexed sourcePara, bytes16 indexed grantId, string message);

    constructor(IPrivacyActionVerifier verifier_) PrivacyAction(verifier_) {}

    function post(uint32 sourcePara, bytes16 grantId, string calldata message) external {
        uint256 length = bytes(message).length;
        require(length > 0 && length <= MAX_MESSAGE_BYTES, "invalid message length");
        consume(sourcePara, grantId, actionHash(this.post.selector, keccak256(bytes(message))));
        emit MessagePosted(sourcePara, grantId, message);
    }
}

contract PrivacyPoll is PrivacyAction {
    uint8 public immutable optionCount;
    uint256 public immutable closesAt;
    mapping(uint8 => uint256) public votes;

    event VoteCast(uint32 indexed sourcePara, bytes16 indexed grantId, uint8 option);

    constructor(IPrivacyActionVerifier verifier_, uint8 optionCount_, uint256 closesAt_)
        PrivacyAction(verifier_)
    {
        require(optionCount_ >= 2, "at least two options");
        require(closesAt_ > block.timestamp, "poll already closed");
        optionCount = optionCount_;
        closesAt = closesAt_;
    }

    function vote(uint32 sourcePara, bytes16 grantId, uint8 option) external {
        require(block.timestamp < closesAt, "poll closed");
        require(option < optionCount, "invalid option");
        consume(sourcePara, grantId, actionHash(this.vote.selector, keccak256(abi.encode(option))));
        votes[option] += 1;
        emit VoteCast(sourcePara, grantId, option);
    }
}
