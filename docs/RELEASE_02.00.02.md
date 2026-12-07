# BlindCrypt 02.00.02 security update

Use this build when creating passphrases or opening recipient envelopes. It rejects repetitive word-list secrets during encryption. Existing ciphertext and private backups still decrypt with their original secrets. To replace a weak secret, create a new encrypted copy and verify it before retiring the old one. Previously distributed copies retain their original protection.

Generated phrases stay masked until you select Show. Only a phrase generated in the file-encryption field and left unedited receives an entropy estimate. Secret fields disable spellchecking and input assistance. The recipient reader bounds the number and encoded lengths of JWE segments before decoding them.

The CLI and browser share the same validation. File formats are compatible with 02.00.01. The independent recipient-cryptography review and native browser/device checks remain tracked in issue #13. The patch is distributed as a prerelease pending those checks.
