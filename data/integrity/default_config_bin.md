# `assets/default_config_bin.json`

CRC32 of every `classes*.dex` (decimal, one per line), XOR with a repeating 10-byte key `base64url("ITYpUnkmO-KElg==")` = `2136295279263be28496`. The key and the file name are stored in the Java string table.

| App | dex count | CRC list matches ZIP central directory |
|---|---|---|
| T-Bank | 31 | 31/31 |
| T-Invest | 13 | 13/13 |
| T-Business | 19 | 19/19 |
