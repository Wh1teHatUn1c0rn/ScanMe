# Security policy

## Reporting a vulnerability

Please report security issues through
[private vulnerability reporting](https://github.com/Wh1teHatUn1c0rn/ScanMe/security/advisories/new)
rather than a public issue, and allow time for a fix before discussing it in the open.

Include the version (`scanme --version`), what you ran, and what happened.

## What counts

- A crafted reply, packet or banner that makes ScanMe run code, write a file other than its `-o` output, or crash mid-scan.
- A port reported closed or filtered that answered with a SYN-ACK.

## What does not

- Sending probes is what ScanMe is for. Decoys spoof source addresses by design.
- Banner grabbing on TLS ports skips certificate checks by design: it only reads what the service announces and sends nothing secret.
- The local services the tests start are test fixtures.

Only use this on systems you own or are authorized to test.

## Supported versions

The latest release is supported. Fixes go to `main` and into the next release; older versions are not patched.
