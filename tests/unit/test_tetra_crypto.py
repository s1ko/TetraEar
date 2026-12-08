"""
Unit tests for TETRA encryption/decryption module.
"""

import pytest
from tetraear.core.crypto import TEADecryptor, TetraKeyManager, tea2_keystream, tea3_keystream


@pytest.mark.unit
class TestTEADecryptor:
    """Test TEADecryptor class."""

    def test_tea1_initialization(self, sample_tea1_key):
        """Test TEA1 decryptor initialization."""
        decryptor = TEADecryptor(sample_tea1_key, algorithm="TEA1")
        assert decryptor.algorithm == "TEA1"
        assert decryptor.key == sample_tea1_key

    def test_tea2_initialization(self, sample_tea2_key):
        """Test TEA2 decryptor initialization."""
        decryptor = TEADecryptor(sample_tea2_key, algorithm="TEA2")
        assert decryptor.algorithm == "TEA2"
        assert decryptor.key == sample_tea2_key

    def test_invalid_key_length_tea1(self):
        """Test that invalid key length raises error for TEA1."""
        invalid_key = bytes([0x00] * 8)  # 64 bits, should be 80
        with pytest.raises(ValueError, match="Key length mismatch"):
            TEADecryptor(invalid_key, algorithm="TEA1")

    def test_invalid_key_length_tea2(self):
        """Test that invalid key length raises error for TEA2."""
        invalid_key = bytes([0x00] * 8)  # 64 bits, should be 80
        with pytest.raises(ValueError, match="Key length mismatch"):
            TEADecryptor(invalid_key, algorithm="TEA2")

    def test_unknown_algorithm(self, sample_tea1_key):
        """Test that unknown algorithm raises error."""
        with pytest.raises(ValueError, match="Unknown algorithm"):
            TEADecryptor(sample_tea1_key, algorithm="TEA5")

    def test_decrypt_block_tea1(self, sample_tea1_key, sample_encrypted_frame):
        """Test TEA1 block decryption."""
        decryptor = TEADecryptor(sample_tea1_key, algorithm="TEA1")
        result = decryptor.decrypt_block(sample_encrypted_frame)
        assert len(result) == 8
        assert isinstance(result, bytes)

    def test_decrypt_block_tea2(self, sample_tea2_key, sample_encrypted_frame):
        """Test TEA2 block decryption."""
        decryptor = TEADecryptor(sample_tea2_key, algorithm="TEA2")
        result = decryptor.decrypt_block(sample_encrypted_frame)
        assert len(result) == 8
        assert isinstance(result, bytes)

    def test_decrypt_block_invalid_size(self, sample_tea1_key):
        """Test that invalid block size raises error."""
        decryptor = TEADecryptor(sample_tea1_key, algorithm="TEA1")
        invalid_block = bytes([0x00] * 4)  # 4 bytes, should be 8
        with pytest.raises(ValueError, match="block must be 8 bytes"):
            decryptor.decrypt_block(invalid_block)

    def test_decrypt_ecb_mode(self, sample_tea1_key):
        """Test ECB mode decryption."""
        decryptor = TEADecryptor(sample_tea1_key, algorithm="TEA1")
        # Encrypt 16 bytes (2 blocks)
        encrypted_data = bytes([0x12] * 16)
        result = decryptor.decrypt(encrypted_data, iv=None)
        assert len(result) == 16
        assert isinstance(result, bytes)

    def test_decrypt_cbc_mode(self, sample_tea1_key):
        """Test CBC mode decryption."""
        decryptor = TEADecryptor(sample_tea1_key, algorithm="TEA1")
        encrypted_data = bytes([0x12] * 16)
        iv = bytes([0x00] * 8)
        result = decryptor.decrypt(encrypted_data, iv=iv)
        assert len(result) == 16
        assert isinstance(result, bytes)

    def test_decrypt_invalid_length(self, sample_tea1_key):
        """Test that non-multiple-of-8 data raises error."""
        decryptor = TEADecryptor(sample_tea1_key, algorithm="TEA1")
        invalid_data = bytes([0x00] * 7)  # Not multiple of 8
        with pytest.raises(ValueError, match="must be multiple of 8 bytes"):
            decryptor.decrypt(invalid_data)

    def test_decrypt_cbc_invalid_iv(self, sample_tea1_key):
        """Test that invalid IV size raises error."""
        decryptor = TEADecryptor(sample_tea1_key, algorithm="TEA1")
        encrypted_data = bytes([0x00] * 8)
        invalid_iv = bytes([0x00] * 4)  # Should be 8 bytes
        with pytest.raises(ValueError, match="IV must be 8 bytes"):
            decryptor.decrypt(encrypted_data, iv=invalid_iv)

    def test_tea3_decrypt(self, sample_tea2_key, sample_encrypted_frame):
        """Test TEA3 decryption (real keystream generator)."""
        decryptor = TEADecryptor(sample_tea2_key, algorithm="TEA3")
        result = decryptor.decrypt_block(sample_encrypted_frame)
        assert len(result) == 8

    def test_tea4_decrypt(self, sample_tea2_key, sample_encrypted_frame):
        """Test TEA4 decryption (delegates to TEA2 generator)."""
        decryptor = TEADecryptor(sample_tea2_key, algorithm="TEA4")
        result = decryptor.decrypt_block(sample_encrypted_frame)
        assert len(result) == 8


@pytest.mark.unit
class TestTEAKeystreamVectors:
    """Keystream generators validated against MidnightBlueLabs/TETRA_crypto vectors."""

    def test_tea2_vector_zero_key(self):
        """tea2(0x12345678, 00*10) -> A7 98 39 E4 BA 88 EE 54 A0 29 (tests.c)."""
        got = tea2_keystream(0x12345678, bytes(10), 10)
        assert got == bytes.fromhex("A79839E4BA88EE54A029")

    def test_tea2_vector_pattern_key(self):
        """tea2(0x12345678, 11..AA) -> 64 70 4E A9 D7 DC 25 60 81 39 (tests.c)."""
        key = bytes.fromhex("112233445566778899AA")
        got = tea2_keystream(0x12345678, key, 10)
        assert got == bytes.fromhex("64704EA9D7DC25608139")

    def test_tea3_vector_zero_key(self):
        """tea3(0x11111111, 00*10) -> 06 A6 58 8C 5D 9A 99 6D D2 5E (tests.c)."""
        got = tea3_keystream(0x11111111, bytes(10), 10)
        assert got == bytes.fromhex("06A6588C5D9A996DD25E")

    def test_tea3_vector_pattern_key(self):
        """tea3(0x01234567, A7 98..) -> 02 49 1E F5 57 C5 1C 17 73 0C (tests.c)."""
        key = bytes.fromhex("A79839E4BA88EE54A029")
        got = tea3_keystream(0x01234567, key, 10)
        assert got == bytes.fromhex("02491EF557C51C17730C")

    def test_keystream_key_length_enforced(self):
        """Generators reject keys that are not 10 bytes."""
        with pytest.raises(ValueError, match="80-bit key"):
            tea2_keystream(0, bytes(16), 8)
        with pytest.raises(ValueError, match="80-bit key"):
            tea3_keystream(0, bytes(16), 8)

    def test_decrypt_block_xor_keystream(self, sample_tea2_key):
        """TEA2 decrypt_block XORs the block against the counter-0 keystream."""
        decryptor = TEADecryptor(sample_tea2_key, algorithm="TEA2")
        block = bytes(range(8))
        result = decryptor.decrypt_block(block)
        expected = bytes(a ^ b for a, b in zip(block, tea2_keystream(0, sample_tea2_key, 8)))
        assert result == expected

    def test_decrypt_block_counter_advances(self, sample_tea2_key):
        """Second decrypt_block uses the next frame number (CTR-style)."""
        decryptor = TEADecryptor(sample_tea2_key, algorithm="TEA2")
        first = decryptor.decrypt_block(bytes(8))
        second = decryptor.decrypt_block(bytes(8))
        assert first == tea2_keystream(0, sample_tea2_key, 8)
        assert second == tea2_keystream(1, sample_tea2_key, 8)

    def test_decrypt_multiblock_continuity(self, sample_tea2_key):
        """decrypt() over 16 bytes equals XOR with 16 continuous keystream bytes."""
        decryptor = TEADecryptor(sample_tea2_key, algorithm="TEA2")
        data = bytes([0x5A] * 16)
        result = decryptor.decrypt(data)
        ks = tea2_keystream(0, sample_tea2_key, 8) + tea2_keystream(1, sample_tea2_key, 8)
        assert result == bytes(a ^ b for a, b in zip(data, ks))


@pytest.mark.unit
class TestTetraKeyManager:
    """Test TetraKeyManager class."""

    def test_key_manager_initialization(self):
        """Test key manager initialization."""
        manager = TetraKeyManager()
        assert manager.keys == {}

    def test_add_key(self):
        """Test adding a key."""
        manager = TetraKeyManager()
        key = bytes([0x00] * 10)
        manager.add_key("TEA1", "0", key)
        assert manager.has_key("TEA1", "0")
        assert manager.get_key("TEA1", "0") == key

    def test_get_key_not_found(self):
        """Test getting a non-existent key."""
        manager = TetraKeyManager()
        assert manager.get_key("TEA1", "0") is None

    def test_has_key(self):
        """Test checking if key exists."""
        manager = TetraKeyManager()
        assert not manager.has_key("TEA1", "0")
        manager.add_key("TEA1", "0", bytes([0x00] * 10))
        assert manager.has_key("TEA1", "0")

    def test_load_key_file(self, tmp_path):
        """Test loading keys from file."""
        key_file = tmp_path / "keys.txt"
        key_file.write_text("# Comment line\nTEA1:0:00112233445566778899\nTEA2:1:00112233445566778899AABBCCDDEEFF\n")

        manager = TetraKeyManager()
        manager.load_key_file(str(key_file))

        assert manager.has_key("TEA1", "0")
        assert manager.has_key("TEA2", "1")
        assert manager.get_key("TEA1", "0") == bytes.fromhex("00112233445566778899")
        assert manager.get_key("TEA2", "1") == bytes.fromhex("00112233445566778899AABBCCDDEEFF")

    def test_load_key_file_not_found(self):
        """Test loading non-existent key file."""
        manager = TetraKeyManager()
        with pytest.raises(FileNotFoundError):
            manager.load_key_file("nonexistent.txt")

    def test_load_key_file_invalid_format(self, tmp_path):
        """Test loading key file with invalid format."""
        key_file = tmp_path / "keys.txt"
        key_file.write_text("INVALID_FORMAT\n")

        manager = TetraKeyManager()
        # Should not raise, but log warning
        manager.load_key_file(str(key_file))
        assert len(manager.keys) == 0

    def test_case_insensitive_algorithm(self):
        """Test that algorithm names are case-insensitive."""
        manager = TetraKeyManager()
        key = bytes([0x00] * 10)
        manager.add_key("tea1", "0", key)
        assert manager.has_key("TEA1", "0")
        assert manager.get_key("TEA1", "0") == key
