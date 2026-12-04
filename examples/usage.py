"""keyguard walkthrough. Run from the project root:  python examples/usage.py

Uses a temporary folder; omit it (KeyManager()) to use the OS default location.
"""

import tempfile

from keyguard import KeyManager

with tempfile.TemporaryDirectory() as tmp:
    km = KeyManager(tmp)
    km.create_key("keyone")

    token = km.encrypt("keyone", "hi")
    print("decrypted:", km.decrypt("keyone", token))

    km.rotate_key("keyone")                      # version 2 is used from now on
    print("old token:", km.decrypt("keyone", token))   # warning, returns None

    token = km.reencrypt("keyone", token)        # move the token to version 2
    print("after reencrypt:", km.decrypt("keyone", token))

    km.destroy_key("keyone", 1)                  # erase the old version
    print(km.list_versions("keyone"))
