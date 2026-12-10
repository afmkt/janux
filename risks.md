1. Certifi is a curated collection of Root Certificates for validating the trustworthiness of SSL certificates while verifying the identity of TLS hosts. From 2019.03.09 until 2026.10.18, the certifi root certificate store included emSign root certificates with intermediates revoked after key compromise. An attacker able to intercept network traffic and present a certificate chaining through the compromised hierarchy could impersonate a trusted TLS host, exposing or altering protected communications. This issue is fixed in version 2026.10.18.The worst case impact for these vulnerabilities can be "Certificate not properly validated".
```We recommend updating from 2026.7.22 to 2026.10.18.```



2. When the CA certificate passed to RustCrypto x509-cert's CrlBuilder has an Authority Key Identifier (AKI) extension, which every intermediate CA certificate has, the builder copies that AKI into the CRL. As a result, the CRL names the CA's parent's key instead of the key that actually signed the CRL. This violates RFC 5280 §5.2.1. OpenSSL and Windows then can't match the CRL to its issuer, so they report revocation status as unknown, even when the CRL clearly lists the certificate as revoked.
Details
// x509-cert/src/builder.rs @ c478c6b, CrlBuilder::new_with_this_update
let aki = match issuer.tbs_certificate.get_extension::()? {
    Some((_, aki)) => aki,          //  { /* compute SHA-1 of issuer's public key; this branch is correct */ }
};
Why the tests don't catch it:
both tests in tests/builder_crl.rs (https://github.com/RustCrypto/formats/blob/c478c6bb0db65677e85e2c0297962817eed90352/x509 cert/tests/builder_crl.rs) issue the CRL from a self-signed root. A root's parent is itself, so copying its AKI happens to give the right answer. The bug only appears when an intermediate CA issues the CRL.
Proof of concept
Create a throwaway 3-level PKI with a root, intermediate, and leaf certificate that names a CRL distribution point
Use CrlBuilder::new to sign an empty CRL with the intermediate certificate
Host the CRL at the defined distribution point
Attempt to use the leaf certificate with a target that uses OpenSSl or Windows CryptoAPI for certificate verification
Observe that both OpenSSL and Windows CryptoAPI fail to verify the CRL and defer the leaf certificate trust decision to the application's own logic
Impact
Any CRL whose issuer certificate carries an AKI extension. RFC 5280 requires an AKI on every non-self-signed certificate, so in practice that means every intermediate or issuing CA.
Impact depends on the business logic of how clients handle certificate verification when their named CRL cannot be verified.
Clients designed to fail closed will reject every certificate that names such a CRL.
Clients designed to fail open will always silently accept a revoked certificate.The worst case impact for these vulnerabilities can be "Software does not perform according to its specification".
```We recommend updating from 0.2.5 to 0.3.1.```



3. When a Hickory DNS forwarder or stub resolver caches a response, it also stores the EDNS(0) OPT pseudo-RR that the response included, if any. If OPT records in responses contain many options, this could consume excessive amounts of memory. These cached OPT records are not otherwise used.The worst case impact for these vulnerabilities can be "Attacker can trigger DOS-attack".
```We recommend updating from 0.26.3 to 0.26.4.```

4. The `vite` dev server builds its browser-external and optional peer dependency virtual modules by embedding the module ID from the request URL without escaping it. An unauthenticated attacker who can reach the dev server can request a crafted `/@id/` URL that injects code into one of these modules. Because Vite trusts the generated module, imports in the injected code bypass the `server.fs` allow list and expose arbitrary files, and the code Vite evaluates for `new Worker` and `import.meta.glob` lets the attacker run code on the machine that runs the dev server.
```Upgrade the `vite` library to the patch version.```

5. Using window.location.href or similar redirection methods with unvalidated user input can lead to cross-site scripting (XSS). If an attacker controls part of the URL, they may inject malicious scripts that execute in the victim’s browser, potentially allowing session hijacking, data theft, or other unauthorized actions. Proper validation and encoding of user-controlled values are required before using them in redirects or client-side navigation.

```Avoid using window.location.href or similar redirection methods with unvalidated user input. Only allow redirects to trusted, predefined destinations or validate the input against a strict allowlist. When possible, use fixed URLs or server-side redirection logic, and ensure any user-controlled values are properly validated and encoded before use.```


6. hickory-net is affected by 3 vulnerabilities. To learn more about each one, consult the table below.The worst case impact for these vulnerabilities can be "Insufficient verification of data authenticity" and "Attacker can forge cryptographic signature".
```In order to fix all of these vulnerabilities, update hickory-net in janux to 0.26.4 or upgrade one at a time below.```


7. rusqlite is affected by 3 vulnerabilities. To learn more about each one, consult the table below.The worst case impact for these vulnerabilities can be "DoS or RCE possible due to use after free", "DoS possible due to memory leak" and "DoS or RCE possible due to NULL pointer dereference".
```In order to fix all of these vulnerabilities, update rusqlite in janux to 0.42.0 or upgrade one at a time below.```