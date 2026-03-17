#!/usr/bin/env python3
"""
poh-cli.py — Proof of Humanity Command Line Interface
Interacts with the local UDS (Unix Domain Socket) daemon safely passing arguments
without keeping cryptographically sensitive material in memory any longer than
strictly necessary on the client side.
"""

import argparse
import sys
import json
import socket

SOCKET_PATH = "/tmp/poh_daemon.sock"

def send_ipc_command(payload: dict) -> dict:
    """Connect to the daemon, send a JSON payload, and return the JSON response."""
    try:
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.connect(SOCKET_PATH)
        
        # We append a newline so the daemon's readline() knows the payload is over
        msg = json.dumps(payload) + "\n"
        client.sendall(msg.encode("utf-8"))
        
        # Read the raw response
        response_data = client.recv(8192)
        client.close()
        
        if not response_data:
            return {"status": "error", "message": "Daemon returned an empty response."}
            
        return json.loads(response_data.decode("utf-8").strip())
        
    except FileNotFoundError:
        print(f"[\033[91mFATAL\033[0m] Socket not found at {SOCKET_PATH}")
        print("Is the Proof of Humanity Daemon (poc_daemon_ipc.py) running?")
        sys.exit(1)
    except ConnectionRefusedError:
        print("[\033[91mFATAL\033[0m] Connection refused by daemon. It might be frozen or crashing.")
        sys.exit(1)
    except json.JSONDecodeError:
        print("[\033[91mFATAL\033[0m] Daemon returned malformed JSON.")
        sys.exit(1)
    except Exception as e:
        print(f"[\033[91mFATAL\033[0m] IPC Error: {e}")
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(
        description="Proof of Humanity — Secure Messaging CLI"
    )
    subparsers = parser.add_subparsers(dest="command", required=True, help="Available commands")

    # ── COMMAND: register ──────────────────────────────────────────────────
    parser_register = subparsers.add_parser(
        "register", 
        help="Generates a new Master Keypair locked in securing RAM and registers device."
    )
    
    # ── COMMAND: link ──────────────────────────────────────────────────────
    parser_link = subparsers.add_parser(
        "link", 
        help="Fetches the 2048D Ring-LWE pre-key bundle for a target user."
    )
    parser_link.add_argument("user_id", type=str, help="Target user's Anonymous ID")
    
    # ── COMMAND: send ──────────────────────────────────────────────────────
    parser_send = subparsers.add_parser(
        "send", 
        help="Hands a plaintext message to the UDS daemon for Fan-Out lattice encryption."
    )
    parser_send.add_argument("--to", required=True, type=str, help="Target user's Anonymous ID")
    parser_send.add_argument("--message", required=True, type=str, help="Plaintext message to dispatch")

    args = parser.parse_args()

    # Route argument to IPC payload structure
    if args.command == "register":
        payload = {"action": "register"}
    elif args.command == "link":
        payload = {"action": "link", "target_user": args.user_id}
    elif args.command == "send":
        payload = {"action": "send", "target_user": args.to, "message": args.message}
    else:
        sys.exit(1)

    print(f"[*] Dispatching '{args.command}' request to local daemon...")
    response = send_ipc_command(payload)
    
    # Parse IPC Daemon strictly structured responses
    if response.get("status") == "success":
        print(f"[\033[92mSUCCESS\033[0m] {response.get('message', '')}")
        if "fingerprint" in response:
            print(f"    ↳ Identity Fingerprint: \033[96m{response['fingerprint']}\033[0m")
    else:
        print(f"[\033[91mERROR\033[0m] {response.get('message', 'Unknown failure')}")


if __name__ == "__main__":
    main()
