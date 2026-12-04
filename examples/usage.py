"""keyguard walkthrough: encrypt, rotate, revoke, recover from a compromise.

Run from the project root:  python examples/usage.py
Uses a temporary directory; omit storage_dir to use the OS default location.
"""

import logging
import tempfile

from keyguard import KeyCompromisedError, KeyManager

logging.basicConfig(level=logging.INFO, format="  log: %(message)s")

with tempfile.TemporaryDirectory() as tmp:
    km = KeyManager(tmp)
    km.create_key("customer-data")

    # Encrypt: just the key name and the data.
    card = km.encrypt("customer-data", "4111 1111 1111 1111")
    print("decrypted:", km.decrypt("customer-data", card))

    # Rotate: new data uses v2, old data keeps working.
    km.rotate_key("customer-data")
    print("old token needs re-encryption:", km.needs_reencryption(card))

    # Revoke v1: it can no longer encrypt, but its data is still readable.
    km.revoke_key("customer-data", 1, reason="scheduled rotation")
    print("still readable after revoke:", km.decrypt("customer-data", card))

    # Migrate, then destroy v1 for good.
    card = km.reencrypt(card)
    km.destroy_key("customer-data", 1)

    # Compromise of the active key: revoke, rotate, migrate, destroy.
    km.revoke_key("customer-data", 2, compromised=True, reason="leaked in incident 7")
    km.rotate_key("customer-data")
    try:
        km.decrypt("customer-data", card)
    except KeyCompromisedError as exc:
        print("blocked:", exc)
    card = km.reencrypt(card, allow_compromised=True)
    km.destroy_key("customer-data", 2)
    print("recovered:", km.decrypt("customer-data", card))

    for info in km.list_versions("customer-data"):
        print(f"  v{info.version}: {info.state.value:<11} reason={info.revocation_reason}")
