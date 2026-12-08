"""
RTL-SDR signal capture module for TETRA decoding.
"""

import os
import sys
from pathlib import Path

# Add bundled DLL search paths (Windows).
if sys.platform == "win32":
    try:
        tetraear_root = Path(__file__).resolve().parents[1]
        dll_dir = tetraear_root / "bin"

        for dll_path in (dll_dir, tetraear_root):
            if not dll_path.exists():
                continue
            dll_path_str = str(dll_path)
            if dll_path_str not in os.environ.get("PATH", ""):
                os.environ["PATH"] = dll_path_str + os.pathsep + os.environ.get("PATH", "")
            if hasattr(os, "add_dll_directory"):
                os.add_dll_directory(dll_path_str)
    except (OSError, AttributeError):
        pass  # Fallback if methods fail

import logging
import shutil
import subprocess
import threading
import warnings

import numpy as np


# Lazy import of RtlSdr to avoid DLL loading issues during import
try:
    with warnings.catch_warnings():
        warnings.filterwarnings(
            "ignore",
            message=r"pkg_resources is deprecated as an API\..*",
            category=UserWarning,
        )
        from rtlsdr import RtlSdr
    RTL_SDR_AVAILABLE = True
except (ImportError, OSError, AttributeError):
    RTL_SDR_AVAILABLE = False
    RtlSdr = None  # type: ignore

HACKRF_AVAILABLE = shutil.which("hackrf_transfer") is not None

logger = logging.getLogger(__name__)


class RTLCapture:
    """Handles RTL-SDR device configuration and signal capture."""

    def __init__(self, frequency=400e6, sample_rate=1.8e6, gain="auto"):
        """
        Initialize RTL-SDR capture.

        Args:
            frequency: Center frequency in Hz
            sample_rate: Sample rate in Hz
            gain: Gain setting ('auto' or numeric value)
        """
        self.frequency = frequency
        self.sample_rate = sample_rate
        self.gain = gain
        self.sdr = None

    def open(self):
        """
        Open and configure RTL-SDR device.

        Returns:
            bool: True if device opened successfully, False otherwise

        Raises:
            RuntimeError: If RTL-SDR library is not available
        """
        if not RTL_SDR_AVAILABLE:
            logger.error("RTL-SDR library not available")
            return False

        try:
            self.sdr = RtlSdr()

            # Validate and round sample rate to nearest valid RTL-SDR rate
            # Valid rates: 0.225, 0.9, 1.024, 1.536, 1.8, 1.92, 2.048, 2.4, 2.56, 2.88, 3.2 MHz
            valid_rates = [0.225e6, 0.9e6, 1.024e6, 1.536e6, 1.8e6, 1.92e6, 2.048e6, 2.4e6, 2.56e6, 2.88e6, 3.2e6]
            closest_rate = min(valid_rates, key=lambda x: abs(x - self.sample_rate))
            if abs(closest_rate - self.sample_rate) > 0.1e6:  # More than 100kHz difference
                logger.warning(
                    f"Sample rate {self.sample_rate / 1e6:.3f} MHz is not valid for RTL-SDR, using {closest_rate / 1e6:.3f} MHz"
                )
            self.sample_rate = closest_rate
            self.sdr.sample_rate = self.sample_rate
            self.sdr.center_freq = self.frequency
            # Handle gain: 'auto' stays as string, numeric values should be numeric
            if isinstance(self.gain, str) and self.gain.lower() == "auto":
                self.sdr.gain = "auto"
            elif isinstance(self.gain, str) and self.gain.isdigit():
                # Convert string numeric value to float/int
                self.sdr.gain = float(self.gain)
            else:
                self.sdr.gain = self.gain
            try:
                self.sdr.set_bias_tee(False)
            except AttributeError:
                # Older librtlsdr.dll doesn't have this function
                pass

            # Try to get serial, but don't fail if we can't
            try:
                serial = self.sdr.get_device_serial_addresses()
                logger.info(f"RTL-SDR opened: {serial}")
            except Exception:
                logger.info("RTL-SDR opened (serial read not available)")

            logger.info(f"Frequency: {self.frequency / 1e6:.2f} MHz")
            logger.info(f"Sample rate: {self.sample_rate / 1e6:.2f} MHz")
            logger.info(f"Gain: {self.gain}")

            return True
        except Exception as e:
            error_msg = str(e)
            logger.error(f"Failed to open RTL-SDR: {e}")

            # Provide helpful error messages
            if "LIBUSB_ERROR_ACCESS" in error_msg or "Access denied" in error_msg:
                logger.error("")
                logger.error("=" * 60)
                logger.error("USB DRIVER ISSUE DETECTED")
                logger.error("=" * 60)
                logger.error("Your RTL-SDR device needs WinUSB driver installed.")
                logger.error("")
                logger.error("SOLUTION:")
                logger.error("1. Download Zadig: https://zadig.akeo.ie/")
                logger.error("2. Run Zadig as Administrator")
                logger.error("3. Options -> List All Devices")
                logger.error("4. Select your RTL-SDR device")
                logger.error("5. Select 'WinUSB' driver")
                logger.error("6. Click 'Install Driver' or 'Replace Driver'")
                logger.error("7. Unplug and replug your RTL-SDR")
                logger.error("8. Try again")
                logger.error("")
                logger.error("See FIX_USB_DRIVER.md for detailed instructions")
                logger.error("=" * 60)

            return False

    def read_samples(self, num_samples=1024 * 1024):
        """
        Read samples from RTL-SDR.

        Args:
            num_samples: Number of samples to read

        Returns:
            Complex numpy array of samples
        """
        if self.sdr is None:
            raise RuntimeError("RTL-SDR device not opened")

        try:
            samples = self.sdr.read_samples(num_samples)
            return samples
        except (OSError, RuntimeError) as e:
            error_msg = str(e)
            # Check for access violation or device errors
            if "access violation" in error_msg.lower() or "exception" in error_msg.lower():
                logger.error(f"RTL-SDR device error: {e}")
                logger.error("Device may be in invalid state. Attempting to recover...")
                # Try to close and reopen
                try:
                    self.sdr.close()
                except:
                    pass
                self.sdr = None
                raise RuntimeError("RTL-SDR device error - please restart the application")
            logger.error(f"Failed to read samples: {e}")
            raise
        except Exception as e:
            logger.error(f"Failed to read samples: {e}")
            raise

    def set_frequency(self, frequency: float):
        """
        Change center frequency.

        Args:
            frequency: New center frequency in Hz
        """
        if self.sdr is None:
            raise RuntimeError("RTL-SDR device not opened")

        try:
            self.frequency = frequency
            self.sdr.center_freq = frequency
            logger.debug(f"Frequency changed to {frequency / 1e6:.3f} MHz")
        except Exception as e:
            logger.error(f"Failed to set frequency: {e}")
            raise

    def close(self):
        """Close RTL-SDR device."""
        if self.sdr is not None:
            self.sdr.close()
            self.sdr = None
            logger.info("RTL-SDR device closed")

    def __enter__(self):
        """Context manager entry."""
        self.open()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit."""
        self.close()


class HackRFCapture:
    """HackRF-compatible drop-in replacement for RTLCapture.

    Uses hackrf_transfer in pipe mode (-r -) to stream IQ samples.
    Converts int8 I/Q pairs to complex numpy arrays (same format as pyrtlsdr).
    """

    def __init__(self, frequency=400e6, sample_rate=2.4e6, gain="auto"):
        self.frequency = frequency
        self.sample_rate = sample_rate
        self.gain = gain
        self.sdr = None  # compat: checked by callers
        self._proc = None
        self._lock = threading.Lock()
        # Parse gain into LNA/VGA
        if isinstance(gain, (int, float)):
            self._lna = min(int(gain), 40)
            self._vga = 32
        else:
            self._lna = 24
            self._vga = 32

    def open(self):
        if not HACKRF_AVAILABLE:
            logger.error("hackrf_transfer not found in PATH")
            return False
        try:
            self._start_transfer()
            logger.info(
                f"HackRF opened at {self.frequency / 1e6:.3f} MHz, "
                f"SR={self.sample_rate / 1e6:.1f} MS/s, LNA={self._lna} VGA={self._vga}"
            )
            return True
        except Exception as e:
            logger.error(f"Failed to open HackRF: {e}")
            return False

    def _start_transfer(self):
        self._stop_transfer()
        cmd = [
            "hackrf_transfer",
            "-r",
            "-",
            "-f",
            str(int(self.frequency)),
            "-s",
            str(int(self.sample_rate)),
            "-a",
            "0",
            "-l",
            str(self._lna),
            "-g",
            str(self._vga),
        ]
        self._proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )

    def _stop_transfer(self):
        if self._proc and self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self._proc.kill()
        self._proc = None

    def read_samples(self, num_samples=1024 * 1024):
        if self._proc is None or self._proc.poll() is not None:
            if self._proc is None:
                raise RuntimeError("HackRF not streaming")
            logger.warning("hackrf_transfer died (rc=%s); restarting stream", self._proc.poll())
            self._start_transfer()
        # Each sample = 2 bytes (int8 I + int8 Q)
        raw = self._proc.stdout.read(num_samples * 2)
        if not raw or len(raw) < 4:
            raise RuntimeError("HackRF stream ended")
        data = np.frombuffer(raw, dtype=np.int8).astype(np.float32)
        # Normalize to [-1, 1] range (same as pyrtlsdr output)
        i_samples = data[0::2] / 128.0
        q_samples = data[1::2] / 128.0
        return i_samples + 1j * q_samples

    def set_frequency(self, frequency):
        with self._lock:
            self.frequency = frequency
            if self._proc and self._proc.poll() is None:
                # Restart transfer at new frequency
                self._start_transfer()
                logger.debug(f"HackRF frequency changed to {frequency / 1e6:.3f} MHz")

    def close(self):
        self._stop_transfer()
        logger.info("HackRF device closed")

    def __enter__(self):
        self.open()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()


def get_capture(frequency=400e6, sample_rate=2.4e6, gain="auto", prefer=None):
    """Factory: return the best available SDR capture device.

    Args:
        prefer: "rtlsdr", "hackrf", or None (auto-detect)

    Returns RTLCapture or HackRFCapture instance (not yet opened).
    """
    if prefer == "hackrf" or (prefer is None and not RTL_SDR_AVAILABLE and HACKRF_AVAILABLE):
        logger.info("Using HackRF backend")
        return HackRFCapture(frequency=frequency, sample_rate=sample_rate, gain=gain)
    if prefer == "rtlsdr" or RTL_SDR_AVAILABLE:
        logger.info("Using RTL-SDR backend")
        return RTLCapture(frequency=frequency, sample_rate=sample_rate, gain=gain)
    if HACKRF_AVAILABLE:
        logger.info("RTL-SDR not available, falling back to HackRF")
        return HackRFCapture(frequency=frequency, sample_rate=sample_rate, gain=gain)
    raise RuntimeError("No SDR device available (need RTL-SDR or HackRF)")
