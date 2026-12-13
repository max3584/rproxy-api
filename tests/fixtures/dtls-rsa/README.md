# DTLS with an RSA key (#433)

`rsa2048.pem` / `rsa2048.key`: a self-signed RSA 2048 server certificate (not a CA, so TLS clients take it as the end entity) for `media.test`
and its PKCS#8 key, valid for 100 years. rcgen with ring cannot make RSA keys, so
they were made once with OpenSSL:

```sh
openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 36500 -subj /CN=media.test \
	-addext subjectAltName=DNS:media.test -addext basicConstraints=critical,CA:FALSE \
	-addext keyUsage=critical,digitalSignature,keyEncipherment -addext extendedKeyUsage=serverAuth \
	-keyout rsa2048.key -out rsa2048.pem
```

DTLS (dtls13; the webrtc-rs `dtls` crate up to v0.5.2) cannot sign with an RSA server key, so a DTLS rule with this pair
is refused when it is created; a TCP TLS rule with the same pair works.
Test data only: the key is not secret.
