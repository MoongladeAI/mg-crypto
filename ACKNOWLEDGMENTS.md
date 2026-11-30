# Acknowledgments

## Dedication

> *Dedicated to my Godchildren.*
> *The promise of a better future for you must be anchored in cryptographic truth.*
>
> *And to the friends who believed in me, even when they didn't understand why. Thank you.*

---

## Thanks

This library builds upon decades of patient maintenance and open standards authored by the global cryptography and systems engineering community. We are especially indebted to the maintainers of the [Rust Project](https://www.rust-lang.org/), the [RustCrypto](https://github.com/RustCrypto) collective, [dalek-cryptography](https://github.com/dalek-cryptography), [serde](https://serde.rs/), and the [IETF](https://www.ietf.org/) working groups whose standard specifications guide every line in this repository.

We are deeply grateful to the [Future Caribbean](https://futurecaribbean.net/) community for nurturing builders across the region, and to the researchers pushing the boundaries of safe, sovereign computation.

---

## Intellectual & Engineering Influences

The architecture of `mg-crypto`—strictly enforcing `#![forbid(unsafe_code)]`, zero-allocation parsers, and defense against adversarial serialization traps—is shaped by the work and philosophies of:

- [Daniel J. Bernstein (djb)](https://cr.yp.to/) — for pioneering high-speed constant-time cryptography, Curve25519, and Ed25519.
- [Phil Zimmermann](https://www.philzimmermann.com/) — for standing firm for civilian cryptographic sovereignty and authoring PGP.
- [Whitfield Diffie](https://en.wikipedia.org/wiki/Whitfield_Diffie) & [Martin Hellman](https://en.wikipedia.org/wiki/Martin_Hellman) — for introducing public-key cryptography to the modern world.
- [Ben Laurie](https://www.links.org/) & [Adam Langley](https://www.imperialviolet.org/) — for RFC 6962 Certificate Transparency, verifiable log structures, and modern TLS discipline.
- [Linus Torvalds](https://en.wikipedia.org/wiki/Linus_Torvalds) & [John Carmack](https://en.wikipedia.org/wiki/John_Carmack) — for ruthless mechanical sympathy, pragmatic zero-nonsense systems design, and performance clarity.

*These are acknowledgments of intellectual and architectural influence. They do not imply that the individuals or organizations named here participated in, reviewed, or endorsed this codebase.*
