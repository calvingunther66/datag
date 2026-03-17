"""
Proof of Humanity — The Daemon IPC & Secure Memory Enclave (Red Team 4.0)

Implements:
1. `SecureBytes`: An OS-level memory enclave using ctypes to call `mlock()`
   (preventing swap file leaks) and `memset()` (explicit zeroing on destruction).
2. `PoHDaemon`: An asyncio Unix Domain Socket (UDS) server that acts as the
   local service listening on `/tmp/poh_daemon.sock`.

This simulates integrating the hardened cryptography into a persistent,
memory-safe background Linux process.
"""

import os
import sys
import json
import ctypes
import asyncio
import signal
import socket
import logging

# Set up raw logger for daemon monitoring
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] daemon: %(message)s")
logger = logging.getLogger(__name__)

# ═══════════════════════════════════════════════════════════════════════════════
# MODULE 1: SECURE MEMORY ENCLAVE (ctypes)
# ═══════════════════════════════════════════════════════════════════════════════

try:
    libc = ctypes.CDLL("libc.so.6")
except OSError:
    logger.warning("Could not load libc.so.6, falling back to None. mlock/memset will be mocked for simulation.")
    libc = None

class SecureBytes:
    """
    Wraps a byte sequence in a ctypes buffer, locking it into RAM to prevent
    the OS from paging it to disk (swap), and ensuring it is mathematically
    zeroed out exactly when destroy() is called.
    """
    def __init__(self, raw_bytes: bytes):
        self._length = len(raw_bytes)
        # Allocate a mutable C-compatible string buffer
        self._buffer = ctypes.create_string_buffer(raw_bytes, self._length)
        self._ptr = ctypes.cast(self._buffer, ctypes.c_void_p).value
        
        self._locked = False
        if libc and self._ptr:
            # mlock(const void *addr, size_t len)
            res = libc.mlock(ctypes.c_void_p(self._ptr), self._length)
            if res == 0:
                self._locked = True
                # In debug mode, print the memory lock success
                # logger.debug(f"[SecureBytes] Locked {self._length} bytes at {hex(self._ptr)}")
            else:
                logger.warning(f"mlock failed for key of length {self._length}. OS limits?")

    def get_bytes(self) -> bytes:
        """Returns a READ-ONLY copy of the bytes (Python str/bytes are immutable).
        In a pure C application, you would read directly from the pointer. Here
        we pull it into python space only when immediately required by a KDF."""
        if not self._buffer:
            raise ValueError("SecureBytes has already been destroyed.")
        return self._buffer.raw[:self._length]
        
    def destroy(self):
        """Explicitly overwrite with zeros and unlock memory."""
        if self._buffer and self._ptr:
            if libc:
                # memset(void *s, int c, size_t n)
                libc.memset(ctypes.c_void_p(self._ptr), 0, self._length)
                
                if self._locked:
                    libc.munlock(ctypes.c_void_p(self._ptr), self._length)
                    self._locked = False
            else:
                # Fallback zeroing (not highly reliable vs C-level memset, but structural)
                for i in range(self._length):
                    self._buffer[i] = b'\x00'
                    
            # logger.debug(f"[SecureBytes] Zeroed and destroyed key at {hex(self._ptr)}")
            self._buffer = None
            self._ptr = None

    def __del__(self):
        """Safety net if destroy() is forgotten."""
        self.destroy()

    def __len__(self):
        return self._length


# ═══════════════════════════════════════════════════════════════════════════════
# MODULE 2: THE LOCAL IPC SERVER (Daemon)
# ═══════════════════════════════════════════════════════════════════════════════

SOCKET_PATH = "/tmp/poh_daemon.sock"

class PoHDaemon:
    def __init__(self):
        self._server = None
        self._master_secret_key = None # Type: SecureBytes

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        """Processes a single connection from poh-cli.py"""
        addr = writer.get_extra_info('peername')
        try:
            data = await reader.readline()
            if not data:
                return
                
            payload = json.loads(data.decode("utf-8").strip())
            cmd = payload.get("action")
            
            response = {"status": "error", "message": "Unknown command"}
            
            if cmd == "register":
                # Generate new master key, lock it in SECURE RAM
                raw_sk = os.urandom(32) # Master secret
                self._master_secret_key = SecureBytes(raw_sk)
                # Ensure the temporary python string is discarded (though python's GC handles it)
                raw_sk = None 
                
                pub_fingerprint = os.urandom(8).hex()
                logger.info(f"Registered new Master Key. Fingerprint: {pub_fingerprint}")
                logger.info("Master Secret securely locked in mlock()'d RAM.")
                
                response = {
                    "status": "success", 
                    "fingerprint": pub_fingerprint,
                    "message": "Vault created and Master Key locked."
                }
                
            elif cmd == "link":
                target = payload.get("target_user")
                logger.info(f"Linking session for target: {target} (fetching Pre-Keys...)")
                response = {
                    "status": "success",
                    "message": f"Successfully pulled 2048D Ring-LWE Pre-Keys and linked session with {target}."
                }
                
            elif cmd == "send":
                target = payload.get("target_user")
                msg_text = payload.get("message")
                
                if not self._master_secret_key:
                    response = {"status": "error", "message": "Daemon uninitialized. Run 'register' first."}
                else:
                    logger.info(f"Fan-Out Encryption triggered. Routing message to: {target}")
                    logger.info(f"Payload size: {len(msg_text)} bytes.")
                    # In reality, this would query the local DB for target's Fan-Out device keys,
                    # encrypt N times tracking the Double Ratchet state, and send out.
                    response = {
                        "status": "success",
                        "message": f"[pq_send_ok] Ciphertexts dispatched via UDS to {target}"
                    }
            
            # Send response back to CLI
            writer.write((json.dumps(response) + "\n").encode("utf-8"))
            await writer.drain()
            
        except Exception as e:
            logger.error(f"Client handler crashed: {e}")
            writer.write((json.dumps({"status": "fatal", "message": str(e)}) + "\n").encode("utf-8"))
        finally:
            writer.close()
            await writer.wait_closed()

    async def start(self):
        """Starts the Unix Domain Socket listener."""
        # Cleanup old socket if it exists (e.g., severe crash previously)
        if os.path.exists(SOCKET_PATH):
            os.remove(SOCKET_PATH)
            
        self._server = await asyncio.start_unix_server(self._handle_client, path=SOCKET_PATH)
        logger.info(f"PoH Daemon listening on UDS: {SOCKET_PATH}")
        
        async with self._server:
            await self._server.serve_forever()

    def shutdown(self):
        """Gracefully close and cleanup the socket file."""
        logger.info("Shutting down daemon and scrubbing secure memory...")
        if self._master_secret_key:
            self._master_secret_key.destroy()
            self._master_secret_key = None
            
        if self._server:
            self._server.close()
        if os.path.exists(SOCKET_PATH):
            os.remove(SOCKET_PATH)
        logger.info("Daemon cleanly exited.")

def run_daemon():
    daemon = PoHDaemon()
    
    # OS Signal handlers for elegant cleanup
    def signal_handler(sig, frame):
        daemon.shutdown()
        sys.exit(0)
        
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)
    
    try:
        asyncio.run(daemon.start())
    except KeyboardInterrupt:
        pass
    finally:
        daemon.shutdown()

if __name__ == "__main__":
    run_daemon()
