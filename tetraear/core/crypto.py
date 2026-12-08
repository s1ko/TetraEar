"""
TETRA Encryption/Decryption Module

Implements TETRA Encryption Algorithm (TEA) variants for decrypting
encrypted TETRA frames. TEA2/TEA3 keystream generators are ported from
MidnightBlueLabs/TETRA_crypto (tea2.c/tea3.c) and validated against its
test vectors. TEA1 and TEA4 keep the legacy simplified implementations.

Classes:
    TEADecryptor: Decrypts data using TEA algorithms
    TetraKeyManager: Manages encryption keys for TETRA decryption

Example:
    >>> from tetraear.core.crypto import TEADecryptor, TetraKeyManager
    >>> key = bytes.fromhex('00112233445566778899')
    >>> decryptor = TEADecryptor(key, algorithm='TEA2')
    >>> decrypted = decryptor.decrypt_block(encrypted_block)
"""

import struct
import logging
from typing import Optional, Dict

logger = logging.getLogger(__name__)

MASK64 = (1 << 64) - 1

# tea2.c: g_abTea2LutA / g_abTea2LutB
_TEA2_LUT_A = (0x2579, 0x86E5, 0xB6C8, 0x31D6, 0x7394, 0x934D, 0x638E, 0xC68B)
_TEA2_LUT_B = (0xD68A, 0x97A1, 0xB2C9, 0x239E, 0x9C71, 0x36E8, 0xC9B2, 0x6CD1)

# tea2.c: g_abTea2Sbox
_TEA2_SBOX = bytes.fromhex(
    "62DAFDB6BB9CD82AAB286E42E71C789E"
    "FCCA818E323BB4EF9F8BDB940F9AA296"
    "1B7AFFAAC5D6BC24DF4403090B5790BA"
    "7F1FCF719807F8A160F7528DE5D76987"
    "14ED92EBB32FE93DC6505AA7451811C4"
    "CEACF41D82543E49D5EE8435413AEC34"
    "17E0C9FEE8CBE6AE68E26B46C847B2E3"
    "97100EB8765BBEF5A63C8FF6D1AFC05E"
    "7ECD7C516D742C16F2A5656458721EF1"
    "04A8135331B120D3755FA456068A8CD9"
    "701229614F4C1505D2BD7D9B99832B25"
    "D023483FB02E0D0CC7CCB75CF0BF2D4E"
    "40399D213777734B4D5DFADE0080856F"
    "2291DC2638E44A796A6793F3FB19A07B"
    "F9958966B9D4C1DD6333E1C3B5A3C227"
    "0A88A91A6C43EAAD3086365908550102"
)

# tea3.c: g_awTea3LutA / g_awTea3LutB
_TEA3_LUT_A = (0x92A7, 0xA761, 0x974C, 0x6B8C, 0x29CE, 0x176C, 0x39D4, 0x7463)
_TEA3_LUT_B = (0x9D58, 0xA46D, 0x176C, 0x79C4, 0xC62B, 0xB2C9, 0x4D93, 0x2E93)

# tea3.c: g_abTea3Sbox
_TEA3_SBOX = bytes.fromhex(
    "7DBF7B92AE7CF2105A0F617A98760764"
    "EE89F7BAC2020DE8562ECA58C0FA2A01"
    "576E3F4B9CDAA65B412650243EF80A86"
    "B65C34E906881F3933DFD978D8A851B2"
    "09CDA1DD8E62694D232BA9E15394901E"
    "B43BF94E36FEB5D1A28D66CEB7C460ED"
    "964F317935EB8FBB5414CBDE6B2D1982"
    "80AC1705FFA4CFC66F65E674C893F47E"
    "F3439F71AB9A0B8755700CADCCA544E7"
    "464503301AEA6799DB4A42D7AAE4C2D5"
    "F07720C33C16B9E2EF6C3D1B22842F81"
    "1DB13AE57340D018C76A9E9148279572"
    "680E00FCC55FF1F538117FE35E13AF37"
    "E08A491C2147D4DCB0EC8328B8F6A7C9"
    "6359BD328508BED3FD4C2CFBA0C19DB3"
    "528C5D296D04BC25158B129BD675A397"
)


def _expand_iv(frame_number: int, magic: int) -> int:
    """tea2_expand_iv/tea3_compute_iv: 32-bit frame number -> 64-bit IV state."""
    xored = (frame_number ^ magic) & 0xFFFFFFFF
    xored = ((xored << 8) | (xored >> 24)) & 0xFFFFFFFF
    iv = ((frame_number << 32) | xored) & MASK64
    return ((iv >> 8) | (iv << 56)) & MASK64


def _state_word_to_newbyte(word: int, lut: tuple, taps) -> int:
    """tea{1,2,3}_state_word_to_newbyte: 16-bit state word -> derived byte via LUT taps."""
    st0 = word & 0xFF
    st1 = (word >> 8) & 0xFF
    out = 0
    for i in range(8):
        if lut[i] & (1 << taps(st0, st1)):
            out |= 1 << i
        st0 = ((st0 >> 1) | (st0 << 7)) & 0xFF
        st1 = ((st1 >> 1) | (st1 << 7)) & 0xFF
    return out


def _taps_tea2(st0: int, st1: int) -> int:
    """tea2.c: taps on bit 0,2 for bSt0 and bit 0,7 for bSt1."""
    return ((st0 >> 1) & 0x1) | ((st0 >> 1) & 0x2) | ((st1 >> 5) & 0x4) | ((st1 << 3) & 0x8)


def _taps_tea3(st0: int, st1: int) -> int:
    """tea3.c: taps on bit 5,6 for bSt0 and bit 5,6 for bSt1."""
    return ((st0 >> 5) & 0x3) | ((st1 >> 3) & 0xC)


def _reorder_tea2(b: int) -> int:
    """tea2_reorder_state_byte."""
    return (
        ((b << 6) & 0x40)
        | ((b << 3) & 0x10)
        | ((b >> 2) & 0x01)
        | ((b << 2) & 0x20)
        | ((b << 3) & 0x80)
        | ((b >> 4) & 0x02)
        | ((b >> 3) & 0x08)
        | ((b >> 5) & 0x04)
    )


def _reorder_tea3(b: int) -> int:
    """tea3_reorder_state_byte."""
    return (
        ((b << 6) & 0x40)
        | ((b << 1) & 0x20)
        | ((b << 2) & 0x98)
        | ((b >> 4) & 0x04)
        | ((b >> 3) & 0x01)
        | ((b >> 6) & 0x02)
    )


def tea2_keystream(frame_number: int, key: bytes, num_bytes: int) -> bytes:
    """Generate TEA2 keystream bytes (port of tea2.c::tea2).

    Args:
        frame_number: 32-bit IV/frame number (masked to uint32 as in C).
        key: 80-bit key (10 bytes).
        num_bytes: Number of keystream bytes to generate.

    Returns:
        Keystream bytes.
    """
    if len(key) != 10:
        raise ValueError("TEA2 requires an 80-bit key (10 bytes)")
    iv = _expand_iv(frame_number & 0xFFFFFFFF, 0x5A6E3278)
    key_reg = list(key)
    skip_rounds = 51
    out = bytearray()
    for _ in range(num_bytes):
        for _ in range(skip_rounds):
            sbox_out = _TEA2_SBOX[key_reg[0] ^ key_reg[7]]
            key_reg = key_reg[1:] + [sbox_out]
            deriv01 = _state_word_to_newbyte(iv & 0xFFFF, _TEA2_LUT_A, _taps_tea2)
            deriv34 = _state_word_to_newbyte((iv >> 24) & 0xFFFF, _TEA2_LUT_B, _taps_tea2)
            reord5 = _reorder_tea2((iv >> 40) & 0xFF)
            new_byte = ((iv >> 56) ^ (iv >> 16) ^ reord5 ^ deriv01 ^ sbox_out) & 0xFF
            iv = (((iv << 8) ^ (deriv34 << 24)) | new_byte) & MASK64
        out.append((iv >> 56) & 0xFF)
        skip_rounds = 19
    return bytes(out)


def tea3_keystream(frame_number: int, key: bytes, num_bytes: int) -> bytes:
    """Generate TEA3 keystream bytes (port of tea3.c::tea3).

    Same signature and key length as tea2_keystream, different sbox input,
    state derivation positions and mixing.
    """
    if len(key) != 10:
        raise ValueError("TEA3 requires an 80-bit key (10 bytes)")
    iv = _expand_iv(frame_number & 0xFFFFFFFF, 0xC43A7D51)
    key_reg = list(key)
    skip_rounds = 51
    out = bytearray()
    for _ in range(num_bytes):
        for _ in range(skip_rounds):
            sbox_out = (_TEA3_SBOX[key_reg[7] ^ key_reg[2]] ^ key_reg[0]) & 0xFF
            key_reg = key_reg[1:] + [sbox_out]
            deriv12 = _state_word_to_newbyte((iv >> 8) & 0xFFFF, _TEA3_LUT_A, _taps_tea3)
            deriv56 = _state_word_to_newbyte((iv >> 40) & 0xFFFF, _TEA3_LUT_B, _taps_tea3)
            reord4 = _reorder_tea3((iv >> 32) & 0xFF)
            new_byte = ((iv >> 56) ^ reord4 ^ deriv12 ^ sbox_out) & 0xFF
            iv = (((iv << 8) ^ (deriv56 << 40)) | new_byte) & MASK64
        out.append((iv >> 56) & 0xFF)
        skip_rounds = 19
    return bytes(out)


class TEADecryptor:
    """
    TETRA Encryption Algorithm (TEA) decryptor.

    Implements decryption for TEA1, TEA2, TEA3, and TEA4 algorithms used in
    TETRA radio systems. Supports both ECB and CBC decryption modes.

    TEA2/TEA3/TEA4 apply the real keystream generator as a CTR-style stream:
    each decrypt_block XORs 8 bytes of keystream derived from an internal
    counter that advances by one per block, so multi-block ECB/CBC decryption
    stays coherent. TEA1 keeps the legacy simplified block implementation.

    Attributes:
        algorithm (str): The TEA algorithm variant ('TEA1', 'TEA2', 'TEA3', 'TEA4')
        key (bytes): The decryption key (10 bytes / 80 bits for all variants)

    Example:
        >>> key = bytes.fromhex('00112233445566778899')  # 80-bit key
        >>> decryptor = TEADecryptor(key, algorithm='TEA2')
        >>> decrypted = decryptor.decrypt_block(encrypted_data)
    """

    # Key lengths in bits for each algorithm (all 80 bits in the TETRA spec)
    KEY_LENGTHS = {
        "TEA1": 80,  # 80 bits (10 bytes)
        "TEA2": 80,  # 80 bits (10 bytes)
        "TEA3": 80,  # 80 bits (10 bytes)
        "TEA4": 80,  # 80 bits (10 bytes)
    }

    def __init__(self, key: bytes, algorithm: str = "TEA1"):
        """
        Initialize TEA decryptor.

        Args:
            key: Encryption key (10 bytes / 80 bits for TEA1-TEA4)
            algorithm: Algorithm variant ('TEA1', 'TEA2', 'TEA3', 'TEA4')

        Raises:
            ValueError: If algorithm is unknown or key length is incorrect

        Example:
            >>> key = bytes.fromhex('00112233445566778899')
            >>> decryptor = TEADecryptor(key, algorithm='TEA1')
        """
        self.algorithm = algorithm.upper()
        self.key = key
        self._ks_counter = 0
        self._validate_key()

    def _validate_key(self) -> None:
        """
        Validate key length for selected algorithm.

        Raises:
            ValueError: If algorithm is unknown or key length doesn't match
        """
        expected_length = self.KEY_LENGTHS.get(self.algorithm)
        if expected_length is None:
            raise ValueError(f"Unknown algorithm: {self.algorithm}")

        if len(self.key) * 8 != expected_length:
            raise ValueError(
                f"Key length mismatch for {self.algorithm}: expected {expected_length} bits, got {len(self.key) * 8} bits"
            )

    def _tea1_decrypt_block(self, block: bytes) -> bytes:
        """
        Decrypt a block using TEA1 (80-bit key).

        Legacy simplified TEA-like implementation (pre-port). The reference
        tea1.c keystream generator is not wired here; TEA2/TEA3/TEA4 use the
        ported generators instead.

        Args:
            block: 64-bit encrypted block (8 bytes)

        Returns:
            Decrypted block (8 bytes)

        Raises:
            ValueError: If block size is not 8 bytes
        """
        if len(block) != 8:
            raise ValueError("TEA1 block must be 8 bytes")

        # Extract key components (80-bit key = 10 bytes)
        key_words = []
        for i in range(0, 10, 2):
            key_words.append(struct.unpack(">H", self.key[i : i + 2])[0])

        # Extract block as two 32-bit words
        v0, v1 = struct.unpack(">II", block)

        # TEA1 decryption (simplified - actual TEA1 is proprietary)
        delta = 0x9E3779B9
        sum_val = delta * 32

        for _ in range(32):
            v1 -= ((v0 << 4) ^ (v0 >> 5) ^ sum_val) + v0 ^ (key_words[(sum_val >> 11) & 3] + sum_val)
            v1 &= 0xFFFFFFFF
            sum_val -= delta
            v0 -= ((v1 << 4) ^ (v1 >> 5) ^ sum_val) + v1 ^ (key_words[sum_val & 3] + sum_val)
            v0 &= 0xFFFFFFFF

        return struct.pack(">II", v0, v1)

    def _tea2_decrypt_block(self, block: bytes) -> bytes:
        """
        Decrypt a block using TEA2 (80-bit key, real keystream generator).

        XORs the block against 8 keystream bytes from tea2_keystream, using
        the internal counter as frame number and advancing it per block.

        Args:
            block: 64-bit encrypted block (8 bytes)

        Returns:
            Decrypted block (8 bytes)

        Raises:
            ValueError: If block size is not 8 bytes
        """
        if len(block) != 8:
            raise ValueError("TEA2 block must be 8 bytes")

        ks = tea2_keystream(self._ks_counter, self.key, 8)
        self._ks_counter = (self._ks_counter + 1) & 0xFFFFFFFF
        return bytes(a ^ b for a, b in zip(block, ks))

    def _tea3_decrypt_block(self, block: bytes) -> bytes:
        """
        Decrypt a block using TEA3 (80-bit key, real keystream generator).

        Same CTR-style scheme as TEA2 with the tea3_keystream generator
        (different sbox input, derivation positions and mixing).

        Args:
            block: 64-bit encrypted block (8 bytes)

        Returns:
            Decrypted block (8 bytes)

        Raises:
            ValueError: If block size is not 8 bytes
        """
        if len(block) != 8:
            raise ValueError("TEA3 block must be 8 bytes")

        ks = tea3_keystream(self._ks_counter, self.key, 8)
        self._ks_counter = (self._ks_counter + 1) & 0xFFFFFFFF
        return bytes(a ^ b for a, b in zip(block, ks))

    def _tea4_decrypt_block(self, block: bytes) -> bytes:
        """
        Decrypt a block using TEA4 (80-bit key).

        TEA4 is AES-based in the ETSI spec but no reference implementation
        exists in TETRA_crypto, so it keeps delegating to the TEA2 generator.

        Args:
            block: 64-bit encrypted block (8 bytes)

        Returns:
            Decrypted block (8 bytes)
        """
        return self._tea2_decrypt_block(block)

    def decrypt_block(self, block: bytes) -> bytes:
        """
        Decrypt a single block based on selected algorithm.

        Args:
            block: Encrypted block (8 bytes for 64-bit block ciphers)

        Returns:
            Decrypted block (8 bytes)

        Raises:
            ValueError: If algorithm is unsupported or block size is invalid
        """
        if self.algorithm == "TEA1":
            return self._tea1_decrypt_block(block)
        elif self.algorithm == "TEA2":
            return self._tea2_decrypt_block(block)
        elif self.algorithm == "TEA3":
            return self._tea3_decrypt_block(block)
        elif self.algorithm == "TEA4":
            return self._tea4_decrypt_block(block)
        else:
            raise ValueError(f"Unsupported algorithm: {self.algorithm}")

    def decrypt(self, data: bytes, iv: Optional[bytes] = None) -> bytes:
        """
        Decrypt data using CBC mode (default) or ECB.

        Args:
            data: Encrypted data (must be multiple of 8 bytes)
            iv: Initialization vector (for CBC mode). If None, uses ECB mode.
                Must be 8 bytes if provided.

        Returns:
            Decrypted data

        Raises:
            ValueError: If data length is not multiple of 8 bytes or IV is invalid

        Example:
            >>> decryptor = TEADecryptor(key, 'TEA2')
            >>> # ECB mode
            >>> decrypted = decryptor.decrypt(encrypted_data)
            >>> # CBC mode
            >>> iv = bytes([0] * 8)
            >>> decrypted = decryptor.decrypt(encrypted_data, iv=iv)
        """
        if len(data) % 8 != 0:
            raise ValueError("Data length must be multiple of 8 bytes")

        if iv is None:
            # ECB mode
            decrypted = b""
            for i in range(0, len(data), 8):
                block = data[i : i + 8]
                decrypted += self.decrypt_block(block)
            return decrypted
        else:
            # CBC mode
            if len(iv) != 8:
                raise ValueError("IV must be 8 bytes")

            decrypted = b""
            prev_block = iv

            for i in range(0, len(data), 8):
                block = data[i : i + 8]
                decrypted_block = self.decrypt_block(block)
                decrypted += bytes(a ^ b for a, b in zip(decrypted_block, prev_block))
                prev_block = block

            return decrypted


class TetraKeyManager:
    """
    Manages TETRA encryption keys.

    Provides functionality to load, store, and retrieve encryption keys for
    different TEA algorithms. Supports loading keys from files and managing
    multiple keys per algorithm.

    Attributes:
        keys (Dict[str, Dict[str, bytes]]): Nested dictionary storing keys
            Format: {algorithm: {key_id: key_bytes}}

    Example:
        >>> manager = TetraKeyManager()
        >>> manager.load_key_file('keys.txt')
        >>> key = manager.get_key('TEA1', '0')
    """

    def __init__(self):
        """
        Initialize key manager.

        Creates an empty key storage structure.
        """
        self.keys: Dict[str, Dict[str, bytes]] = {}

    def load_key_file(self, filepath: str) -> None:
        """
        Load keys from file.

        File format (one key per line):
            ALGORITHM:KEY_ID:HEX_KEY

        Lines starting with '#' are treated as comments and ignored.
        Blank lines are ignored.

        Args:
            filepath: Path to key file

        Raises:
            FileNotFoundError: If key file doesn't exist
            ValueError: If key format is invalid

        Example:
            Key file content:
            # TEA1 Keys
            TEA1:0:0123456789ABCDEF0123
            TEA2:1:0123456789ABCDEF0123
        """
        try:
            with open(filepath, "r") as f:
                for line_num, line in enumerate(f, 1):
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue

                    try:
                        parts = line.split(":")
                        if len(parts) != 3:
                            logger.warning(f"Invalid key format at line {line_num}: {line}")
                            continue

                        algorithm, key_id, hex_key = parts
                        algorithm = algorithm.upper()
                        key_bytes = bytes.fromhex(hex_key)

                        if algorithm not in self.keys:
                            self.keys[algorithm] = {}

                        self.keys[algorithm][key_id] = key_bytes
                        logger.info(f"Loaded {algorithm} key {key_id}")

                    except ValueError as e:
                        logger.warning(f"Error parsing key at line {line_num}: {e}")

        except FileNotFoundError:
            logger.error(f"Key file not found: {filepath}")
            raise
        except Exception as e:
            logger.error(f"Error loading key file: {e}")
            raise

    def get_key(self, algorithm: str, key_id: str = "0") -> Optional[bytes]:
        """
        Get key for specified algorithm and ID.

        Args:
            algorithm: Algorithm name ('TEA1', 'TEA2', etc.)
            key_id: Key identifier (default: '0')

        Returns:
            Key bytes or None if not found

        Example:
            >>> manager = TetraKeyManager()
            >>> manager.add_key('TEA1', '0', key_bytes)
            >>> key = manager.get_key('TEA1', '0')
        """
        algorithm = algorithm.upper()
        if algorithm in self.keys and key_id in self.keys[algorithm]:
            return self.keys[algorithm][key_id]
        return None

    def add_key(self, algorithm: str, key_id: str, key: bytes) -> None:
        """
        Add a key to the manager.

        Args:
            algorithm: Algorithm name ('TEA1', 'TEA2', etc.)
            key_id: Key identifier
            key: Key bytes

        Example:
            >>> manager = TetraKeyManager()
            >>> key = bytes.fromhex('00112233445566778899')
            >>> manager.add_key('TEA1', '0', key)
        """
        algorithm = algorithm.upper()
        if algorithm not in self.keys:
            self.keys[algorithm] = {}
        self.keys[algorithm][key_id] = key

    def has_key(self, algorithm: str, key_id: str = "0") -> bool:
        """
        Check if a key exists.

        Args:
            algorithm: Algorithm name
            key_id: Key identifier

        Returns:
            True if key exists, False otherwise

        Example:
            >>> manager = TetraKeyManager()
            >>> if manager.has_key('TEA1', '0'):
            ...     key = manager.get_key('TEA1', '0')
        """
        algorithm = algorithm.upper()
        return algorithm in self.keys and key_id in self.keys[algorithm]
