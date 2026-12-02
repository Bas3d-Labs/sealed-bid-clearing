// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import { BLS2 } from "bls-solidity/libraries/BLS2.sol";
import { IThresholdKeyVerifier } from "../interfaces/IThresholdKeyVerifier.sol";

/// @title ThresholdKeyVerifier
/// @notice Verifies threshold-BLS12-381 identity decryption keys on EIP-2537 chains
///         (Robinhood Chain 4663 / 46630, Arbitrum, Ethereum Pectra).
///
/// @dev A single threshold-BLS12-381 signature `sigma_id = s * H1(identity)` in G1
///      simultaneously serves as:
///      1. The Boneh-Franklin FO-IBE decryption key for all ciphertexts tagged to `identity`.
///      2. A 128-bit verifiable tie-break seed `sha256(sigma_id)`.
///
///      Verification enforces:
///      - canonical 48-byte compressed G1 encoding (C=1, I=0, x < p)
///      - witness y-coordinate field range and sign-bit binding (witness path)
///      - curve membership, prime-order subgroup membership, and pairing equation
///        via a single EIP-2537 0x0f (BLS12_PAIRING_CHECK) call (~102,900 gas)
///      - EIP-150 gas guard before invoking precompile 0x0f
///      - constructor 4-way self-test (positive + negative on compressed & witness paths)
contract ThresholdKeyVerifier is IThresholdKeyVerifier {
    error InvalidPublicKey();
    error PositiveSelfTestFailed();
    error NegativeSelfTestFailed();
    error InsufficientVerifierGas();
    error InvalidPairingResponse();

    /// @notice Standard IETF RFC 9380 BLS12-381 G1 hash-to-curve DST.
    string public constant override DST =
        "BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_";

    uint256 internal constant COMPRESSED_SIGNATURE_LENGTH = 48;

    /// @dev BLS12-381 base field modulus p = P_HI * 2^256 + P_LO.
    uint128 internal constant P_HI = 0x1a0111ea397fe69a4b1ba7b6434bacd7;
    uint256 internal constant P_LO =
        0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab;

    uint128 internal constant MAX_X_HI = 0x1fffffffffffffffffffffffffffffff;

    uint256 internal constant BLS12_PAIRING_CHECK = 0x0f;
    uint256 internal constant PAIRING_GAS = 500_000;
    uint256 internal constant PAIRING_GAS_RESERVE = 10_000;

    /// @dev Negated G2 generator (-G2) in EIP-2537 (c0 || c1) order.
    uint128 internal constant NEG_G2_X0_HI = 0x024aa2b2f08f0a91260805272dc51051;
    uint256 internal constant NEG_G2_X0_LO =
        0xc6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8;
    uint128 internal constant NEG_G2_X1_HI = 0x13e02b6052719f607dacd3a088274f65;
    uint256 internal constant NEG_G2_X1_LO =
        0x596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e;
    uint128 internal constant NEG_G2_Y0_HI = 0x0d1b3cc2c7027888be51d9ef691d77bc;
    uint256 internal constant NEG_G2_Y0_LO =
        0xb679afda66c73f17f9ee3837a55024f78c71363275a75d75d86bab79f74782aa;
    uint128 internal constant NEG_G2_Y1_HI = 0x13fa4d4a0ad8b1ce186ed5061789213d;
    uint256 internal constant NEG_G2_Y1_LO =
        0x993923066dddaf1040bc3ff59f825c78df74f2d75467e25e0f55f8a00fa030ed;

    /// @dev Immutable threshold committee master public key PK2 in EIP-2537 (c0 || c1) order.
    uint128 internal immutable PK_X0_HI;
    uint256 internal immutable PK_X0_LO;
    uint128 internal immutable PK_X1_HI;
    uint256 internal immutable PK_X1_LO;
    uint128 internal immutable PK_Y0_HI;
    uint256 internal immutable PK_Y0_LO;
    uint128 internal immutable PK_Y1_HI;
    uint256 internal immutable PK_Y1_LO;

    /// @param pk Committee master public key PK2 in EIP-2537 (c0 || c1) limb encoding.
    /// @param selfTestIdentity Genesis self-test identity bytes32 (must be non-zero).
    /// @param selfTestSignature Canonical 48-byte G1 signature over `selfTestIdentity`.
    /// @param selfTestYHi Upper 128 bits of `selfTestSignature` y-coordinate.
    /// @param selfTestYLo Lower 256 bits of `selfTestSignature` y-coordinate.
    constructor(
        PublicKeyG2 memory pk,
        bytes32 selfTestIdentity,
        bytes memory selfTestSignature,
        uint128 selfTestYHi,
        uint256 selfTestYLo
    ) {
        if (
            !_isFieldElement(pk.x0Hi, pk.x0Lo)
                || !_isFieldElement(pk.x1Hi, pk.x1Lo)
                || !_isFieldElement(pk.y0Hi, pk.y0Lo)
                || !_isFieldElement(pk.y1Hi, pk.y1Lo)
                || (
                    pk.x0Hi == 0 && pk.x0Lo == 0 && pk.x1Hi == 0 && pk.x1Lo == 0
                        && pk.y0Hi == 0 && pk.y0Lo == 0 && pk.y1Hi == 0
                        && pk.y1Lo == 0
                )
        ) {
            revert InvalidPublicKey();
        }

        PK_X0_HI = pk.x0Hi;
        PK_X0_LO = pk.x0Lo;
        PK_X1_HI = pk.x1Hi;
        PK_X1_LO = pk.x1Lo;
        PK_Y0_HI = pk.y0Hi;
        PK_Y0_LO = pk.y0Lo;
        PK_Y1_HI = pk.y1Hi;
        PK_Y1_LO = pk.y1Lo;

        // 4-way constructor self-test (matches DrandQuicknetBeaconVerifier discipline).
        bytes32 expectedSeed = sha256(selfTestSignature);
        bytes memory negativeSignature = abi.encodePacked(selfTestSignature);
        negativeSignature[0] = bytes1(uint8(negativeSignature[0]) ^ 0x20);

        (bool verified, bytes32 seed) =
            _verifyIdentityKey(selfTestIdentity, selfTestSignature);
        if (!verified || seed != expectedSeed) {
            revert PositiveSelfTestFailed();
        }

        (verified, seed) =
            _verifyIdentityKey(selfTestIdentity, negativeSignature);
        if (verified || seed != bytes32(0)) {
            revert NegativeSelfTestFailed();
        }

        (verified, seed) = _verifyIdentityKeyWithWitness(
            selfTestIdentity,
            selfTestSignature,
            selfTestYHi,
            selfTestYLo
        );
        if (!verified || seed != expectedSeed) {
            revert PositiveSelfTestFailed();
        }

        (uint128 negativeYHi, uint256 negativeYLo) =
            _negateY(selfTestYHi, selfTestYLo);
        (verified, seed) = _verifyIdentityKeyWithWitness(
            selfTestIdentity,
            negativeSignature,
            negativeYHi,
            negativeYLo
        );
        if (verified || seed != bytes32(0)) {
            revert NegativeSelfTestFailed();
        }
    }

    /// @inheritdoc IThresholdKeyVerifier
    function publicKey() external view override returns (PublicKeyG2 memory) {
        return PublicKeyG2({
            x0Hi: PK_X0_HI,
            x0Lo: PK_X0_LO,
            x1Hi: PK_X1_HI,
            x1Lo: PK_X1_LO,
            y0Hi: PK_Y0_HI,
            y0Lo: PK_Y0_LO,
            y1Hi: PK_Y1_HI,
            y1Lo: PK_Y1_LO
        });
    }

    /// @inheritdoc IThresholdKeyVerifier
    function verifyIdentityKey(
        bytes32 identity,
        bytes calldata signature
    )
        external
        view
        override
        returns (bool verified, bytes32 tieBreakSeed)
    {
        return _verifyIdentityKey(identity, signature);
    }

    /// @inheritdoc IThresholdKeyVerifier
    function verifyIdentityKeyWithWitness(
        bytes32 identity,
        bytes calldata signature,
        uint128 yHi,
        uint256 yLo
    )
        external
        view
        override
        returns (bool verified, bytes32 tieBreakSeed)
    {
        return _verifyIdentityKeyWithWitness(identity, signature, yHi, yLo);
    }

    function _verifyIdentityKey(
        bytes32 identity,
        bytes memory signature
    )
        internal
        view
        returns (bool verified, bytes32 tieBreakSeed)
    {
        if (identity == bytes32(0)) {
            return (false, bytes32(0));
        }

        (bool canonical,,,) = _decodeCanonicalG1Compressed(signature);
        if (!canonical) {
            return (false, bytes32(0));
        }

        BLS2.PointG1 memory signaturePoint =
            BLS2.g1UnmarshalCompressed(signature);

        return _verifySignaturePoint(identity, signature, signaturePoint);
    }

    function _verifyIdentityKeyWithWitness(
        bytes32 identity,
        bytes memory signature,
        uint128 yHi,
        uint256 yLo
    )
        internal
        view
        returns (bool verified, bytes32 tieBreakSeed)
    {
        if (identity == bytes32(0)) {
            return (false, bytes32(0));
        }

        (bool canonical, uint128 xHi, uint256 xLo, bool signBit) =
            _decodeCanonicalG1Compressed(signature);
        if (!canonical) {
            return (false, bytes32(0));
        }

        if (!_isFieldElement(yHi, yLo)) {
            return (false, bytes32(0));
        }

        if (xHi == 0 && xLo == 0 && yHi == 0 && yLo == 0) {
            return (false, bytes32(0));
        }

        (uint128 oppositeYHi, uint256 oppositeYLo) = _negateY(yHi, yLo);
        bool largerRoot =
            yHi > oppositeYHi || (yHi == oppositeYHi && yLo > oppositeYLo);

        if (signBit != largerRoot) {
            return (false, bytes32(0));
        }

        BLS2.PointG1 memory signaturePoint = BLS2.PointG1(xHi, xLo, yHi, yLo);
        return _verifySignaturePoint(identity, signature, signaturePoint);
    }

    function _decodeCanonicalG1Compressed(
        bytes memory signature
    )
        internal
        pure
        returns (bool canonical, uint128 xHi, uint256 xLo, bool signBit)
    {
        if (signature.length != COMPRESSED_SIGNATURE_LENGTH) {
            return (false, 0, 0, false);
        }

        uint256 wordA;
        assembly {
            wordA := mload(add(signature, 0x20))
            xLo := mload(add(signature, 0x30))
        }

        uint8 first = uint8(wordA >> 248);
        // Require compression bit (0x80) set and infinity bit (0x40) clear.
        if ((first & 0x80) == 0 || (first & 0x40) != 0) {
            return (false, 0, 0, false);
        }

        xHi = uint128(wordA >> 128) & MAX_X_HI;
        if (!_isFieldElement(xHi, xLo)) {
            return (false, 0, 0, false);
        }

        signBit = (first & 0x20) != 0;
        return (true, xHi, xLo, signBit);
    }

    function _isFieldElement(
        uint128 hi,
        uint256 lo
    )
        internal
        pure
        returns (bool)
    {
        return hi < P_HI || (hi == P_HI && lo < P_LO);
    }

    function _negateY(
        uint128 yHi,
        uint256 yLo
    )
        internal
        pure
        returns (uint128 oppositeYHi, uint256 oppositeYLo)
    {
        oppositeYHi = P_HI - yHi;
        unchecked {
            oppositeYLo = P_LO - yLo;
        }
        if (yLo > P_LO) {
            oppositeYHi -= 1;
        }
    }

    function _verifySignaturePoint(
        bytes32 identity,
        bytes memory signature,
        BLS2.PointG1 memory signaturePoint
    )
        internal
        view
        returns (bool verified, bytes32 tieBreakSeed)
    {
        BLS2.PointG1 memory messagePoint =
            BLS2.hashToPoint(bytes(DST), abi.encodePacked(identity));

        if (!_verifyPairing(signaturePoint, messagePoint)) {
            return (false, bytes32(0));
        }

        return (true, sha256(signature));
    }

    function _verifyPairing(
        BLS2.PointG1 memory signature,
        BLS2.PointG1 memory message
    )
        internal
        view
        returns (bool verified)
    {
        uint256[24] memory input;

        input[0] = signature.x_hi;
        input[1] = signature.x_lo;
        input[2] = signature.y_hi;
        input[3] = signature.y_lo;

        input[4] = NEG_G2_X0_HI;
        input[5] = NEG_G2_X0_LO;
        input[6] = NEG_G2_X1_HI;
        input[7] = NEG_G2_X1_LO;
        input[8] = NEG_G2_Y0_HI;
        input[9] = NEG_G2_Y0_LO;
        input[10] = NEG_G2_Y1_HI;
        input[11] = NEG_G2_Y1_LO;

        input[12] = message.x_hi;
        input[13] = message.x_lo;
        input[14] = message.y_hi;
        input[15] = message.y_lo;

        input[16] = PK_X0_HI;
        input[17] = PK_X0_LO;
        input[18] = PK_X1_HI;
        input[19] = PK_X1_LO;
        input[20] = PK_Y0_HI;
        input[21] = PK_Y0_LO;
        input[22] = PK_Y1_HI;
        input[23] = PK_Y1_LO;

        uint256[1] memory out;
        bool callSuccess;
        uint256 returnSize;
        uint256 pairingGas = PAIRING_GAS;
        uint256 precompile = BLS12_PAIRING_CHECK;

        _requirePairingGas();

        assembly {
            callSuccess := staticcall(
                pairingGas,
                precompile,
                input,
                768,
                out,
                32
            )
            returnSize := returndatasize()
        }

        if (!callSuccess) {
            return false;
        }

        if (returnSize != 32 || out[0] > 1) {
            revert InvalidPairingResponse();
        }

        return out[0] == 1;
    }

    function _requirePairingGas() internal view {
        uint256 eip150Minimum = (PAIRING_GAS * 64 + 62) / 63;
        if (gasleft() < eip150Minimum + PAIRING_GAS_RESERVE) {
            revert InsufficientVerifierGas();
        }
    }
}
