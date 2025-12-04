# rust_file_encryptor

## Packet structure
Size (bytes) | What
--- | ---
2 | Format number
1 | Argon salt length (bytes)
4 | Argon memory cost
4 | Argon time cost / iterations
4 | Argon paralellism cost / lanes
? | Argon salt
12 | AES nonce

Name pending