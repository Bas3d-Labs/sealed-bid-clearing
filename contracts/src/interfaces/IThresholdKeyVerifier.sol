// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

/// @title IThresholdKeyVerifier
/// @notice Verifies threshold-BLS12-381 identity decryption keys via EIP-2537.
interface IThresholdKeyVerifier {
    /// @notice EIP-2537 padded G2 public key coordinates (c0 || c1 order).
    struct PublicKeyG2 {
        uint128 x0Hi;
        uint256 x0Lo;
        uint128 x1Hi;
        uint256 x1Lo;
        uint128 y0Hi;
        uint256 y0Lo;
        uint128 y1Hi;
        uint256 y1Lo;
    }

    /// @notice RFC 9380 domain separation tag used for hash-to-G1.
    function DST() external view returns (string memory);

    /// @notice Returns the immutable threshold committee master public key PK2 in G2.
    function publicKey() external view returns (PublicKeyG2 memory);

    /// @notice Verifies a canonical 48-byte compressed G1 decryption key for `identity`.
    /// @param identity Domain-separated 32-byte auction/epoch identity.
    /// @param signature Canonical 48-byte compressed BLS12-381 G1 signature.
    /// @return verified True iff pairing check succeeds and encoding is canonical.
    /// @return tieBreakSeed sha256(signature) if verified, else bytes32(0).
    function verifyIdentityKey(
        bytes32 identity,
        bytes calldata signature
    )
        external
        view
        returns (bool verified, bytes32 tieBreakSeed);

    /// @notice Gas-optimized witness path avoiding on-chain ModExp square root decompression.
    /// @param identity Domain-separated 32-byte auction/epoch identity.
    /// @param signature Canonical 48-byte compressed BLS12-381 G1 signature.
    /// @param yHi Upper 128 bits of the G1 signature y-coordinate.
    /// @param yLo Lower 256 bits of the G1 signature y-coordinate.
    /// @return verified True iff pairing check succeeds and witness matches sign bit.
    /// @return tieBreakSeed sha256(signature) if verified, else bytes32(0).
    function verifyIdentityKeyWithWitness(
        bytes32 identity,
        bytes calldata signature,
        uint128 yHi,
        uint256 yLo
    )
        external
        view
        returns (bool verified, bytes32 tieBreakSeed);
}
