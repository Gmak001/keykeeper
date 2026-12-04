# keyguard functions

| Function | What it does |
|---|---|
| `KeyManager()` | Starts the library. Opens your key storage, unlocked by your Windows or Linux login. Creates nothing. |
| `create_key(name)` | Creates a new key with a unique name. The first call also sets up key storage. |
| `encrypt(name, data)` | Locks your text or bytes with the key's latest version. Returns a text token to save. |
| `decrypt(name, token)` | Unlocks a token made with the current version. Old-version tokens raise `OldKeyVersionError` instead. |
| `rotate_key(name)` | Makes a new key version for all future encryption. Re-encrypt old tokens with `reencrypt()`. |
| `revoke_key(name, version)` | Stops a version from being used. Uses the latest version if none given. |
| `revoke_key(name, version, compromised=True)` | Marks a stolen key. Move its tokens with `reencrypt(name, token, allow_compromised=True)`. |
| `reencrypt(name, token)` | Re-locks an old token with the latest key version. Save the returned token in place of the old. |
| `needs_reencryption(token)` | Tells you if a token uses an old key version and should be re-encrypted. |
| `destroy_key(name, version)` | Permanently erases one old version. Tokens still using it can never be decrypted again. |
| `delete_key(name)` | Permanently erases a key with all its versions and frees the name. Its tokens become unreadable forever. |
| `list_versions(name)` | Shows every version of a key and when it was created. |
| `list_keys()` | Shows the names of all your keys. |

Install: `pip install git+https://github.com/Gmak001/keyguard.git`

```python
from keyguard import KeyManager

km = KeyManager()
km.create_key("keyone")
token = km.encrypt("keyone", "hi")
print(km.decrypt("keyone", token))   # hi
```
