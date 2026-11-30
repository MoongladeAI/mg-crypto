# Notices & Standard Attributions: mg-crypto

This repository, **`mg-crypto`**, contains clean, independent, zero-dependency implementations of official Internet Standards and RFCs published by the **Internet Engineering Task Force (IETF)** and the **IETF Trust**.

---

## 1. IETF Trust Copyright & RFC Rights Attribution

The standards implemented in this repository are based on published Requests for Comments (RFCs) managed by the IETF Trust. In accordance with the IETF Trust Legal Provisions (TLP) and RFC copyright guidelines:

> Copyright (c) IETF Trust and the persons identified as the document authors. All rights reserved.

The following normative specifications are implemented and cited herein:

### 1. RFC 8785: JSON Canonicalization Scheme (JCS)
* **Status:** Standards Track / Proposed Standard
* **Published:** June 2020
* **Authors:** Anders Rundgren, Jordan Rundgren, Samuel Erdtman
* **Official Document URL:** [https://www.rfc-editor.org/rfc/rfc8785](https://www.rfc-editor.org/rfc/rfc8785)
* **Citation:** Rundgren, A., Rundgren, J., and S. Erdtman, "JSON Canonicalization Scheme (JCS)", RFC 8785, DOI 10.17487/RFC8785, June 2020.
* **Component:** `crates/mg-jcs`

### 2. RFC 8032: Edwards-Curve Digital Signature Algorithm (EdDSA)
* **Status:** Informational
* **Published:** January 2017
* **Authors:** Simon Josefsson, Ilari Liusvaara
* **Official Document URL:** [https://www.rfc-editor.org/rfc/rfc8032](https://www.rfc-editor.org/rfc/rfc8032)
* **Citation:** Josefsson, S. and I. Liusvaara, "Edwards-Curve Digital Signature Algorithm (EdDSA)", RFC 8032, DOI 10.17487/RFC8032, January 2017.
* **Component:** `crates/mg-ed25519`

### 3. RFC 6962 & RFC 9162: Certificate Transparency (Merkle Audit Trees)
* **Status:** Experimental / Standards Track
* **Published:** June 2013 (RFC 6962) / December 2021 (RFC 9162)
* **Authors:** Ben Laurie, Adam Langley, Emilia Kasper
* **Official Document URLs:**
  * [https://www.rfc-editor.org/rfc/rfc6962](https://www.rfc-editor.org/rfc/rfc6962)
  * [https://www.rfc-editor.org/rfc/rfc9162](https://www.rfc-editor.org/rfc/rfc9162)
* **Citation:** Laurie, B., Langley, A., and E. Kasper, "Certificate Transparency", RFC 6962, DOI 10.17487/RFC6962, June 2013.
* **Component:** `crates/mg-merkle`

### 4. RFC 3161 & RFC 5816: Internet X.509 Public Key Infrastructure Time-Stamp Protocol (TSP)
* **Status:** Standards Track / Proposed Standard
* **Published:** August 2001 (RFC 3161) / March 2010 (RFC 5816)
* **Authors:** Carl Adams, Patrick Cain, Denis Pinkas, Robert Zuccherato, Stefan Santesson
* **Official Document URLs:**
  * [https://www.rfc-editor.org/rfc/rfc3161](https://www.rfc-editor.org/rfc/rfc3161)
  * [https://www.rfc-editor.org/rfc/rfc5816](https://www.rfc-editor.org/rfc/rfc5816)
* **Citation:** Adams, C., Cain, P., Pinkas, D., and R. Zuccherato, "Internet X.509 Public Key Infrastructure Time-Stamp Protocol (TSP)", RFC 3161, DOI 10.17487/RFC3161, August 2001.
* **Component:** `crates/mg-rfc3161`

### 5. RFC 4880 & RFC 9580: OpenPGP Message Format
* **Status:** Standards Track / Proposed Standard
* **Published:** November 2007 (RFC 4880) / July 2024 (RFC 9580)
* **Authors:** Jon Callas, Lutz Donnerhacke, Hal Finney, David Shaw, Rodney Thayer, Daniel Huigens, Justus Winter, Niibe Yutaka
* **Official Document URLs:**
  * [https://www.rfc-editor.org/rfc/rfc4880](https://www.rfc-editor.org/rfc/rfc4880)
  * [https://www.rfc-editor.org/rfc/rfc9580](https://www.rfc-editor.org/rfc/rfc9580)
* **Citation:** Callas, J., Donnerhacke, L., Finney, H., Shaw, D., and R. Thayer, "OpenPGP Message Format", RFC 4880, DOI 10.17487/RFC4880, November 2007.
* **Component:** `crates/mg-pgp`

---

## 2. Implementation Nature & License Distinction

The implementation code written in Rust within this repository is original work authored by **Moonglade AI** and published under the permissive **MIT License** (`LICENSE`).

The inclusion of RFC text summaries, algorithm specifications, and normative requirement matrices is done under the terms of the IETF Trust Legal Provisions for educational, inter-operability, and standardization compliance purposes.
