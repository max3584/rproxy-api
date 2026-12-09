# P-521 fixtures (#439)

Throwaway test PKI for `tests/tls.rs` (`a_p521_key_loads_for_tcp_tls_but_not_for_dtls`):
a server certificate with an ECDSA P-521 key. With aws-lc-rs (v0.4.25) rustls can
sign with P-521 keys (`ecdsa_secp521r1_sha512`); with ring (up to v0.4.24) such a
`key_file` was refused with `tls_config`. `rcgen` with ring cannot make P-521 keys,
so these were made once with OpenSSL (valid until 2126). The key is a test key and
protects nothing.

- `p521-root.pem`: self-signed, EC P-256, `CN=example p521 root`
- `p521-leaf.pem` / `p521-leaf.key`: EC P-521 (PKCS#8), `CN=p521.test`, `DNS:p521.test`, issued by the root

```sh
openssl ecparam -name prime256v1 -genkey -noout -out root.key
openssl req -x509 -new -key root.key -subj "/CN=example p521 root" -days 36500 -sha256 \
  -addext "basicConstraints=critical,CA:true" -addext "keyUsage=critical,keyCertSign,cRLSign" -out root.pem
openssl ecparam -name secp521r1 -genkey -noout -out leaf.ec && openssl pkcs8 -topk8 -nocrypt -in leaf.ec -out leaf.key
openssl req -new -key leaf.key -subj "/CN=p521.test" -out leaf.csr
openssl x509 -req -in leaf.csr -CA root.pem -CAkey root.key -CAcreateserial -days 36500 -sha256 -extfile leaf.ext -out leaf.pem
```

`leaf.ext`: `basicConstraints=critical,CA:false`, `subjectAltName=DNS:p521.test`,
`keyUsage=critical,digitalSignature`, `extendedKeyUsage=serverAuth,clientAuth`,
`subjectKeyIdentifier=hash`, `authorityKeyIdentifier=keyid`.
