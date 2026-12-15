# Post-Quantum Cryptography Internalization Plan

## Goal

Replace third-party implementations of post-quantum algorithms used by `ring`
with implementations maintained in this repository, while preserving the
existing public APIs and behavior. Migrate one algorithm at a time; do not
remove a production dependency until its internal replacement passes the
acceptance gates below.

## Current state

- **ML-KEM (FIPS 203):** An internal implementation is used by the public API.
  The `ml-kem` crate remains a development dependency as a differential-test
  oracle.
- **ML-DSA (FIPS 204):** Production still uses `ml-dsa` and `rand_core`. An
  internal prototype is available only in tests. It has not been made
  constant-time and must not be promoted to production in its current state.
- **SLH-DSA (FIPS 205):** Production uses the optional `slh-dsa` dependency.
  The public API currently exposes SHA2 and SHAKE variants across all parameter
  sets.

## Security and compatibility requirements

1. Keep public types, function signatures, encodings, context handling, and
   documented error behavior compatible unless a separately reviewed API
   change is approved.
2. Use official NIST test vectors and negative tests in addition to
   differential tests. Agreement with a reference crate is not proof of
   correctness or security.
3. Before production use, review secret-dependent control flow, memory access,
   arithmetic, randomness, zeroization, malformed-input handling, and compiler
   output for supported targets. Constant-time claims require target-specific
   evidence and review; source-level branchless code alone is insufficient.
4. Do not add a variable attempt cap or other shortcut to rejection sampling
   without proving that it preserves the algorithm's correctness, security,
   and failure behavior.
5. Keep each internal implementation behind tests or an explicit non-production
   boundary until its acceptance gate is met. Do not add an automatic fallback
   between implementations in production.

## Phases

### 1. Establish the baseline

- Record the current production and development dependency graph, supported
  targets, public API behavior, and test coverage for each algorithm.
- Keep reference implementations available for differential testing while
  each replacement is being validated.

**Exit gate:** Baseline vectors and API behavior are reproducible in CI.

### 2. Harden and validate ML-KEM

- Validate the internal ML-KEM implementation for ML-KEM-512, ML-KEM-768, and
  ML-KEM-1024 against applicable FIPS 203 vectors.
- Cover deterministic key generation, encapsulation/decapsulation, malformed
  encodings, implicit rejection, and error behavior.
- Review secret handling and side-channel behavior before treating the internal
  implementation as production-ready.
- Keep `ml-kem` as a development-only oracle until these checks pass.

**Exit gate:** All parameter sets pass official vectors, differential and
negative tests, supported-target builds, and security review.

### 3. Complete ML-DSA

- Keep the current internal prototype test-only while completing all three
  parameter sets: ML-DSA-44, ML-DSA-65, and ML-DSA-87.
- Validate key generation, deterministic and randomized signing, verification,
  context binding, signature/key parsing, malformed inputs, and API error
  behavior against FIPS 204 vectors and the reference implementation.
- Redesign and review signing's data-dependent rejection behavior and other
  operations involving secrets. Do not promote the current prototype or remove
  the production `ml-dsa`/`rand_core` dependencies until this is resolved.
- Inspect generated machine code and assess timing behavior on supported
  targets; record limitations for targets where constant-time behavior cannot
  be supported.

**Exit gate:** All parameter sets pass vector, differential, negative,
compatibility, supported-target, and security-review gates.

### 4. Implement and validate SLH-DSA

- Implement the SHA2 and SHAKE variants while preserving the current public
  API and all exposed parameter sets.
- Validate key generation, signing, verification, context handling, encodings,
  and malformed inputs against FIPS 205 vectors and the reference
  implementation.
- Reuse existing reviewed hash primitives where appropriate; do not introduce
  a new dependency for the algorithm implementation.
- Review secret handling, side-channel behavior, memory use, stack use, and
  performance, especially for the larger signature parameter sets.

**Exit gate:** Every exposed variant passes vectors, differential and negative
tests, supported-target builds, API compatibility checks, and security review.

### 5. Cut over and remove dependencies

- Switch production to one validated internal implementation at a time,
  keeping the external crate as a development oracle during the transition.
- Run the relevant algorithm tests, full library tests, feature-specific tests,
  and supported-target builds after each cutover.
- Once an algorithm has passed its gate and the cutover is stable, remove its
  implementation crate from production dependencies. Remove the development
  oracle only after internal tests and official vectors provide sufficient
  independent coverage.
- Remove the direct `rand_core` dependency when no production code needs it;
  update `Cargo.lock` and confirm the production dependency tree no longer
  contains the replaced implementations.

**Final exit gate:** All intended post-quantum operations use internal code;
public APIs and supported configurations remain compatible; required tests,
security reviews, and dependency-tree checks pass.
