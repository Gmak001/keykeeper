# keyguard functions

| Function | What it does |
|---|---|
| `KeyManager()` | Starts the library. Finds or creates your key storage, unlocked automatically by your Windows or Linux login. |
| `KeyManager(allow_decrypt_with_revoked=False)` | Strict mode: revoked versions cannot decrypt. Use `reencrypt()` to move their data. |
| `create_key(name)` | Creates a new key with a unique name. Call it once per key. |
| `encrypt(name, data)` | Locks your text or bytes with the key's latest version. Returns a text token to save. |
| `decrypt(name, token)` | Unlocks a token and returns your original data. Picks the correct key version automatically. |
| `rotate_key(name)` | Makes a new key version for future encryption. Old tokens still decrypt with their old version. |
| `revoke_key(name, version)` | Stops a version from encrypting. Uses the latest version if none given. Old tokens still decrypt. |
| `revoke_key(name, version, compromised=True)` | Marks a stolen key. Its tokens decrypt only when you pass `allow_compromised=True`. |
| `reencrypt(token)` | Re-locks an old token with the latest key version. Save the returned token in place of the old. |
| `needs_reencryption(token)` | Tells you if a token uses an old key version and should be re-encrypted. |
| `destroy_key(name, version)` | Permanently erases one old version. Tokens still using it can never be decrypted again. |
| `delete_key(name, confirm=True)` | Permanently erases a key with all its versions and frees the name. Its tokens become unreadable forever. |
| `list_versions(name)` | Shows every version of a key with its state and dates. |
| `list_keys()` | Shows the names of all your keys. |

Install: `pip install git+https://github.com/Gmak001/keyguard.git`

```python
from keyguard import KeyManager

km = KeyManager()
km.create_key("keyone")
token = km.encrypt("keyone", "hi")
print(km.decrypt("keyone", token))   # hi
```
