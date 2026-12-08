# Chain fixtures (#424)

Throwaway test PKI for `src/tls/chain.rs`: a chain whose intermediate CA has a
1024-bit RSA key, which ring (and so x509-parser's `verify`) refuses to check.
`rcgen` with ring cannot make RSA keys, so these were made once with OpenSSL
(valid until 2126). The key is a test key and protects nothing.

- `rsa1024-root.pem`: self-signed, EC P-256, `CN=example root`
- `rsa1024-intermediate.pem`: RSA 1024, `CN=example rsa1024 intermediate`, issued by the root
- `rsa1024-leaf.pem` / `rsa1024-leaf.key`: EC P-256 (PKCS#8), `CN=rsa1024.example`, issued by the intermediate (sha256WithRSAEncryption)

```sh
openssl ecparam -name prime256v1 -genkey -noout -out root.key
openssl req -x509 -new -key root.key -subj "/CN=example root" -days 36500 -sha256 \
  -addext "basicConstraints=critical,CA:true" -addext "keyUsage=critical,keyCertSign,cRLSign" -out root.pem
openssl genrsa -out int.key 1024
openssl req -new -key int.key -subj "/CN=example rsa1024 intermediate" -out int.csr
openssl x509 -req -in int.csr -CA root.pem -CAkey root.key -CAcreateserial -days 36500 -sha256 -extfile int.ext -out int.pem
openssl ecparam -name prime256v1 -genkey -noout -out leaf.ec && openssl pkcs8 -topk8 -nocrypt -in leaf.ec -out leaf.key
openssl req -new -key leaf.key -subj "/CN=rsa1024.example" -out leaf.csr
openssl x509 -req -in leaf.csr -CA int.pem -CAkey int.key -CAcreateserial -days 36500 -sha256 -extfile leaf.ext -out leaf.pem
```

`int.ext`: `basicConstraints=critical,CA:true`, `keyUsage=critical,keyCertSign,cRLSign`,
`subjectKeyIdentifier=hash`, `authorityKeyIdentifier=keyid`. `leaf.ext`:
`basicConstraints=critical,CA:false`, `subjectAltName=DNS:rsa1024.example`,
`authorityKeyIdentifier=keyid`.
