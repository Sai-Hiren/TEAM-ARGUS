from cryptography import x509

pem_bytes = open("sample_certs/good.pem", "rb").read()
cert = x509.load_pem_x509_certificate(pem_bytes)

print("Subject    :", cert.subject.rfc4514_string())
print("Issuer     :", cert.issuer.rfc4514_string())
print("Starts     :", cert.not_valid_before_utc)
print("Expires    :", cert.not_valid_after_utc)
print("Key size   :", cert.public_key().key_size)
print("Signed with:", cert.signature_hash_algorithm.name)