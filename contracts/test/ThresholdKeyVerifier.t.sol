// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import { Test, console2 } from "forge-std/Test.sol";
import { stdJson } from "forge-std/StdJson.sol";

import { IThresholdKeyVerifier } from "../src/interfaces/IThresholdKeyVerifier.sol";
import { ThresholdKeyVerifier } from "../src/verifiers/ThresholdKeyVerifier.sol";

contract ThresholdKeyVerifierTest is Test {
    using stdJson for string;

    string internal fixture;
    ThresholdKeyVerifier internal verifier;

    bytes32 internal auctionIdentity;
    bytes internal auctionSig;
    uint128 internal auctionYHi;
    uint256 internal auctionYLo;
    bytes32 internal expectedSeed;

    function setUp() public {
        fixture = vm.readFile("test/fixtures/clearing-kat.json");

        IThresholdKeyVerifier.PublicKeyG2 memory pk = IThresholdKeyVerifier
            .PublicKeyG2({
                x0Hi: uint128(fixture.readUint(".committee.pkLimbs.x0Hi")),
                x0Lo: fixture.readUint(".committee.pkLimbs.x0Lo"),
                x1Hi: uint128(fixture.readUint(".committee.pkLimbs.x1Hi")),
                x1Lo: fixture.readUint(".committee.pkLimbs.x1Lo"),
                y0Hi: uint128(fixture.readUint(".committee.pkLimbs.y0Hi")),
                y0Lo: fixture.readUint(".committee.pkLimbs.y0Lo"),
                y1Hi: uint128(fixture.readUint(".committee.pkLimbs.y1Hi")),
                y1Lo: fixture.readUint(".committee.pkLimbs.y1Lo")
            });

        // Deploys and executes the 4-way EIP-2537 0x0f constructor self-test!
        verifier = new ThresholdKeyVerifier(
            pk,
            fixture.readBytes32(".selfTest.identity"),
            fixture.readBytes(".selfTest.signature"),
            uint128(fixture.readUint(".selfTest.yHi")),
            fixture.readUint(".selfTest.yLo")
        );

        auctionIdentity = fixture.readBytes32(".auction.identity");
        auctionSig = fixture.readBytes(".auction.decryptionKey");
        auctionYHi = uint128(fixture.readUint(".auction.yHi"));
        auctionYLo = fixture.readUint(".auction.yLo");
        expectedSeed = fixture.readBytes32(".auction.tieBreakSeed");
    }

    function test_verifyCompressedAndWitnessPathsOnRealEip2537() public view {
        uint256 g0 = gasleft();
        (bool okCompressed, bytes32 seedCompressed) =
            verifier.verifyIdentityKey(auctionIdentity, auctionSig);
        uint256 compressedGas = g0 - gasleft();

        assertTrue(okCompressed, "compressed EIP-2537 pairing check failed");
        assertEq(seedCompressed, expectedSeed, "tieBreakSeed mismatch");

        uint256 g1 = gasleft();
        (bool okWitness, bytes32 seedWitness) = verifier
            .verifyIdentityKeyWithWitness(
                auctionIdentity,
                auctionSig,
                auctionYHi,
                auctionYLo
            );
        uint256 witnessGas = g1 - gasleft();

        assertTrue(okWitness, "witness EIP-2537 pairing check failed");
        assertEq(seedWitness, expectedSeed, "witness tieBreakSeed mismatch");

        console2.log("EIP-2537 verifyIdentityKey (compressed) gas:", compressedGas);
        console2.log("EIP-2537 verifyIdentityKeyWithWitness gas:  ", witnessGas);
    }

    function test_rejectsWrongIdentityAndFlippedSignBit() public view {
        (bool okWrongId, bytes32 seedWrongId) = verifier
            .verifyIdentityKeyWithWitness(
                bytes32(uint256(auctionIdentity) ^ 1),
                auctionSig,
                auctionYHi,
                auctionYLo
            );
        assertFalse(okWrongId);
        assertEq(seedWrongId, bytes32(0));

        bytes memory badSig = abi.encodePacked(auctionSig);
        badSig[0] = bytes1(uint8(badSig[0]) ^ 0x20);
        (bool okBadSig,) = verifier.verifyIdentityKey(auctionIdentity, badSig);
        assertFalse(okBadSig);

        // Wrong witness sign bit must fail before pairing
        (bool okWrongWitness,) = verifier.verifyIdentityKeyWithWitness(
            auctionIdentity,
            badSig,
            auctionYHi,
            auctionYLo
        );
        assertFalse(okWrongWitness);
    }

    function test_rejectsMalformedEncodingsAndZeroIdentity() public view {
        (bool okZeroId,) = verifier.verifyIdentityKey(bytes32(0), auctionSig);
        assertFalse(okZeroId);

        (bool okShort,) =
            verifier.verifyIdentityKey(auctionIdentity, hex"deadbeef");
        assertFalse(okShort);

        // Infinity flag set (0x40)
        bytes memory infSig = abi.encodePacked(auctionSig);
        infSig[0] = bytes1(uint8(infSig[0]) | 0x40);
        (bool okInf,) = verifier.verifyIdentityKey(auctionIdentity, infSig);
        assertFalse(okInf);

        // Out-of-range witness y >= p
        (bool okBadY,) = verifier.verifyIdentityKeyWithWitness(
            auctionIdentity,
            auctionSig,
            type(uint128).max,
            type(uint256).max
        );
        assertFalse(okBadY);
    }
}
