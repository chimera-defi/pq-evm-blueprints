// SPDX-License-Identifier: MIT
pragma solidity ^0.8.39;

interface Vm {
    struct Gas {
        uint64 gasLimit;
        uint64 gasTotalUsed;
        uint64 gasMemoryUsed;
        int64 gasRefunded;
        uint64 gasRemaining;
    }
    function etch(address target, bytes calldata code) external;
    function readFile(string calldata path) external view returns (string memory);
    function parseJsonBytes(string calldata json, string calldata key) external pure returns (bytes memory);
    function parseBytes(string calldata input) external pure returns (bytes memory);
    function lastCallGas() external view returns (Gas memory);
}

contract GasTest {
    Vm constant vm = Vm(address(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D));
    address constant target = address(0x1234);
    event log_named_uint(string key, uint256 value);

    function runtime() internal view returns (bytes memory) {
        return vm.parseJsonBytes(vm.readFile("out/SpxVerifier.yul/SpxVerifier.json"), ".deployedBytecode.object");
    }

    function callVerifier(bytes memory input) internal returns (uint256 result, uint256 gasUsed) {
        (bool ok, bytes memory output) = target.staticcall(input);
        gasUsed = vm.lastCallGas().gasTotalUsed;
        require(ok && output.length == 32, "call failed");
        result = abi.decode(output, (uint256));
    }

    function key(string memory group, uint256 i) internal pure returns (string memory) {
        if (i < 10) return string.concat(".", group, "[", string(abi.encodePacked(bytes1(uint8(48 + i)))), "].calldata");
        return string.concat(".", group, "[1", string(abi.encodePacked(bytes1(uint8(48 + i - 10)))), "].calldata");
    }

    function testRuntime() public view {
        bytes memory code = runtime();
        require(code.length == 1678, "length");
        bytes memory hexText = bytes(vm.readFile("runtime.hex"));
        while (hexText.length > 0 && (hexText[hexText.length - 1] == 0x0a || hexText[hexText.length - 1] == 0x0d)) {
            assembly { mstore(hexText, sub(mload(hexText), 1)) }
        }
        require(keccak256(code) == keccak256(vm.parseBytes(string(hexText))), "runtime");
    }

    function testVectors() public {
        vm.etch(target, runtime());
        string memory vectors = vm.readFile("vectors/kat.json");
        for (uint256 i; i < 5; i++) {
            (uint256 result, uint256 gasUsed) = callVerifier(vm.parseJsonBytes(vectors, key("cases", i)));
            require(result == 1, "case result");
            require(gasUsed >= 54677 && gasUsed <= 54693, "case gas");
            if (i == 0) require(gasUsed == 54685, "case 0 gas");
            emit log_named_uint(string.concat("case ", key("cases", i)), gasUsed);
        }
        for (uint256 i; i < 14; i++) {
            (uint256 result, uint256 gasUsed) = callVerifier(vm.parseJsonBytes(vectors, key("tamper", i)));
            require(result == 0, "tamper result");
            emit log_named_uint(string.concat("tamper ", key("tamper", i)), gasUsed);
        }
    }

    function testInvalidLengths() public {
        vm.etch(target, runtime());
        (uint256 result, uint256 gasUsed) = callVerifier("");
        require(result == 0 && gasUsed == 38, "empty");
        (result, gasUsed) = callVerifier(new bytes(3300));
        require(result == 0 && gasUsed == 204, "zero bytes");
    }
}
