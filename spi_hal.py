"""
Proof of Humanity — SPI Hardware Abstraction Layer (HAL)
Module: spi_hal.py

Provides the Python interface for the Proof of Humanity Linux daemon
to offload Ring-LWE NTT computations to the physical PQ-SPU chip over SPI.

Features:
- Memory Map definitions matching `pq_spu_top.sv`
- Graceful hardware mocking if physical `spidev` is unavailable
- `HardwareNTT`: an asynchronous offload engine replacing `numpy.fft`
- Non-blocking STATUS_REG polling loop yielding to the asyncio event loop
"""

import struct
import asyncio
import logging
from typing import List

# Setup logger
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] spi_hal: %(message)s")
logger = logging.getLogger(__name__)

# Try to import the Linux SPI library
try:
    import spidev  # type: ignore
    SPI_AVAILABLE = True
except ImportError:
    logger.warning("Linux 'spidev' missing or not running on a Raspberry Pi / embedded board.")
    logger.warning("HAL will use the Mock SPI interface for simulation.")
    SPI_AVAILABLE = False


# ═══════════════════════════════════════════════════════════════════════════════
# PQ-SPU MEMORY MAP (Must exactly match pq_spu_top.sv)
# ═══════════════════════════════════════════════════════════════════════════════

ADDR_CMD      = 0x0000
ADDR_STATUS   = 0x0004
ADDR_MEM_A    = 0x1000
ADDR_MEM_B    = 0x2000
ADDR_MEM_OUTA = 0x3000
ADDR_MEM_OUTB = 0x4000

# Constants
N_DIM = 2048
Q_MOD = 12289

# CMD Register Bits
CMD_START = 0x0001
CMD_RESET = 0x0002

# STATUS Register Bits
STATUS_READY = 0x01
STATUS_BUSY  = 0x02
STATUS_DONE  = 0x04

# ═══════════════════════════════════════════════════════════════════════════════
# SPI BUS CONTROLLER
# ═══════════════════════════════════════════════════════════════════════════════

class SPIMaster:
    """Wrapper around spidev handling 16-bit addressing and chunked transfers."""
    
    def __init__(self, bus: int = 0, device: int = 0, speed_hz: int = 10_000_000):
        self._mock = not SPI_AVAILABLE
        self._mock_memory = {}
        
        if not self._mock:
            self.spi = spidev.SpiDev()
            self.spi.open(bus, device)
            self.spi.max_speed_hz = speed_hz
            self.spi.mode = 0  # CPOL=0, CPHA=0 standard
            logger.info(f"Initialized physical SPI at Bus {bus}, CS {device} ({speed_hz/1e6} MHz)")
        else:
            logger.info("Initialized Mock SPI Interface.")
            # Set default ready state
            self._mock_memory[ADDR_STATUS] = struct.pack(">H", STATUS_READY)

    def write_reg(self, addr: int, val_16bit: int):
        """Writes a single 16-bit word to a specific address."""
        # Frame = [Addr_Hi, Addr_Lo, Data_Hi, Data_Lo]
        payload = struct.pack(">HH", addr, val_16bit)
        if not self._mock:
            self.spi.xfer3(list(payload))
        else:
            self._mock_write(addr, payload[2:])  # pyre-ignore

    def read_reg(self, addr: int) -> int:
        """Reads a single 16-bit word from a specific address."""
        # Write address first, then read 2 dummy bytes to clock in the data
        req = struct.pack(">H", addr) + b"\x00\x00"
        if not self._mock:
            res = self.spi.xfer3(list(req))
            return struct.unpack(">H", bytes(res[2:4]))[0]
        else:
            data = self._mock_read(addr, 2)
            return struct.unpack(">H", data)[0]

    def write_block(self, start_addr: int, data_16bit_array: List[int]):
        """Writes an array of 16-bit integers starting at memory offset."""
        # In a real SPI MMIO standard, usually there is an auto-incrementing 
        # address window. We will simulate sending the address followed by the raw buffer.
        addr_hdr = struct.pack(">H", start_addr)
        # Pack array into >H (Big Endian 16-bit unsigned ints)
        packed_data = b"".join(struct.pack(">H", val & 0xFFFF) for val in data_16bit_array)
        
        if not self._mock:
            # Depending on DMA capabilities, chunking might be needed here
            self.spi.xfer3(list(addr_hdr + packed_data))
        else:
            self._mock_write_block(start_addr, packed_data)

    def read_block(self, start_addr: int, length_words: int) -> List[int]:
        """Reads an array of 16-bit integers."""
        addr_hdr = struct.pack(">H", start_addr)
        dummy_clocks = b"\x00" * (length_words * 2)
        
        if not self._mock:
            res = self.spi.xfer3(list(addr_hdr + dummy_clocks))
            raw_bytes = bytes(res[2:])
        else:
            raw_bytes = self._mock_read(start_addr, length_words * 2)
            
        # Unpack back to int array
        return [struct.unpack(">H", raw_bytes[i:i+2])[0] for i in range(0, len(raw_bytes), 2)]  # pyre-ignore

    def close(self):
        if not self._mock:
            self.spi.close()

    # ── MOCK HARDWARE LOGIC FOR SIMULATION ───────────────────────────────
    def _mock_write(self, addr, data: bytes):
        if addr == ADDR_CMD:
            cmd = struct.unpack(">H", data)[0]
            if cmd & CMD_START:
                # Mock shifting state from READY -> BUSY -> DONE
                logger.debug("[Mock SPI] Hardware observed START cmd. Calculating...")
                self._mock_memory[ADDR_STATUS] = struct.pack(">H", STATUS_DONE)
        else:
            self._mock_memory[addr] = data

    def _mock_read(self, addr, length: int) -> bytes:
        if addr == ADDR_STATUS:
            return self._mock_memory.get(ADDR_STATUS, struct.pack(">H", STATUS_READY))
            
        # For block reads (Mem Out), mock returning the addition logic
        if addr >= ADDR_MEM_OUTA and addr < ADDR_MEM_OUTB:
            idx = (addr - ADDR_MEM_OUTA) // 2
            # Mock polynomial convergence
            a_val = struct.unpack(">H", self._mock_memory.get(ADDR_MEM_A + idx*2, b"\x00\x00"))[0]
            return struct.pack(">H", (a_val + 5) % Q_MOD) + b"\x00" * (length-2)
            
        return b"\x00" * length

    def _mock_write_block(self, start_addr, packed_data):
        for i in range(0, len(packed_data), 2):
            self._mock_memory[start_addr + i] = packed_data[i:i+2]


# ═══════════════════════════════════════════════════════════════════════════════
# HARDWARE NTT OFFLOAD ENGINE
# ═══════════════════════════════════════════════════════════════════════════════

class HardwareNTT:
    """
    Replaces software FFT polynomial multiplication with physical SPU execution.
    Asynchronous design prevents stalling the Linux daemon during HW integration.
    """
    def __init__(self, spi_bus: SPIMaster):
        self.spi = spi_bus

    async def compute_butterfly(self, poly_a: List[int], poly_b: List[int]) -> tuple[List[int], List[int]]:
        """
        Sends two 2048D polynomials over SPI to the PQ-SPU, triggers computation,
        polls asynchronously, and retrieves the calculated output.
        """
        if len(poly_a) != N_DIM or len(poly_b) != N_DIM:
            raise ValueError(f"Polynomials must be exactly {N_DIM} dimensions.")

        logger.info(f"Offloading 2048D Butterfly computation to accelerator...")

        # 1. DMA/Block Transfer inputs into BRAM A and B
        self.spi.write_block(ADDR_MEM_A, poly_a)
        self.spi.write_block(ADDR_MEM_B, poly_b)

        # 2. Trigger hardware execution
        self.spi.write_reg(ADDR_CMD, CMD_START)

        # 3. Asynchronously Poll Status Register (Event Loop stays alive)
        timeout_ms = 500
        poll_interval_ms = 1
        elapsed = 0
        
        while elapsed < timeout_ms:
            status = self.spi.read_reg(ADDR_STATUS)
            if status & STATUS_DONE:
                break
            # Yield control back to Daemon's asyncio loop
            await asyncio.sleep(poll_interval_ms / 1000.0)
            elapsed += poll_interval_ms
            
        if elapsed >= timeout_ms:
            raise TimeoutError("Hardware PQ-SPU timed out. STATUS_DONE never asserted.")

        # 4. Fetch the computed NTT convergence coordinates
        logger.debug(f"Hardware calculation complete. Reading output buffers...")
        out_a = self.spi.read_block(ADDR_MEM_OUTA, N_DIM)
        out_b = self.spi.read_block(ADDR_MEM_OUTB, N_DIM)

        # 5. Clear CMD/STATUS registers on chip 
        self.spi.write_reg(ADDR_CMD, CMD_RESET)

        return out_a, out_b


# ═══════════════════════════════════════════════════════════════════════════════
# SIMULATION MAIN
# ═══════════════════════════════════════════════════════════════════════════════
async def _run_hal_test():
    spi = SPIMaster()
    engine = HardwareNTT(spi)
    
    # Generate mock python 2048D polynomials
    test_a = [i % Q_MOD for i in range(2048)]
    test_b = [(i * 2) % Q_MOD for i in range(2048)]
    
    try:
        res_a, res_b = await engine.compute_butterfly(test_a, test_b)
        logger.info(f"Successfully retrieved array outputs! Out_A length: {len(res_a)}")
        logger.info(f"Sample Output A[0:5] = {res_a[:5]}")  # pyre-ignore
    finally:
        spi.close()

if __name__ == "__main__":
    asyncio.run(_run_hal_test())
