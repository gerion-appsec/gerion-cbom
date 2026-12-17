# SPDX-FileCopyrightText: 2026 Elihú Salcedo
# SPDX-License-Identifier: AGPL-3.0-or-later

package policies

import rego.v1

# Inventory quantum-safety policy for `gerion-cbom check` and the viewer.
# Supports three profiles via `input.profile`:
#   - `default` (when omitted): classical weakness + NIST PQC vs classical public-key.
#   - `nist-ir-8547`: NIST IR 8547 (Final, October 27, 2026) transition schedule.
#   - `cnsa-2.0`: NSA CNSA 2.0 (U/OO/194427-22, September 2022, updated for FIPS 203/204)
#     with system category via `input.cnsa_category` (default:
#     `web-browsers-servers-and-cloud-services`).
#
# Optional `input.fail_before` (integer year) restricts `quantum_safe.deny` to
# denied verdicts whose `deadline` is at or before that year, plus every
# `weak` verdict, which is broken today.
#
# The viewer and `gerion-cbom check` evaluate this file compiled to Wasm
# (`policy.wasm`). Keep the `quantum_safe.verdicts` and `quantum_safe.deny`
# entrypoints, and use only builtins that OPA implements inside Wasm: the
# hosts provide none.

# ---------------------------------------------------------------------------
# Profile and category configuration
# ---------------------------------------------------------------------------

active_profile := input.profile if {
	input.profile in {"default", "nist-ir-8547", "cnsa-2.0"}
} else := "default"

# NSA CNSA 2.0 Cybersecurity Advisory (U/OO/194427-22, September 2022),
# Timeline Table: exclusive-use year for quantum-resistant public-key
# algorithms per system category.
# Symmetric (AES-256) and hashing (SHA-384/512) were mandated in CNSA 1.0 and
# carry the 2030 exclusive-use deadline across categories.
cnsa_category_deadlines := {
	"web-browsers-servers-and-cloud-services": 2033,
	"software-and-firmware-signing": 2030,
	"traditional-networking-equipment": 2030,
	"operating-systems": 2033,
	"niche-equipment": 2033,
	"custom-applications-and-legacy-equipment": 2033,
}

cnsa_category_labels := {
	"web-browsers-servers-and-cloud-services": "web browsers, servers and cloud services",
	"software-and-firmware-signing": "software and firmware signing",
	"traditional-networking-equipment": "traditional networking equipment",
	"operating-systems": "operating systems",
	"niche-equipment": "niche equipment",
	"custom-applications-and-legacy-equipment": "custom applications and legacy equipment",
}

year_text := {
	2030: "2030",
	2033: "2033",
	2035: "2035",
}

active_cnsa_category := input.cnsa_category if {
	cnsa_category_deadlines[input.cnsa_category]
} else := "web-browsers-servers-and-cloud-services"

cnsa_pk_deadline := cnsa_category_deadlines[active_cnsa_category]

cnsa_symmetric_deadline := 2030

# NIST IR 8547 (Final, October 27, 2026), Transition to Post-Quantum
# Cryptography Standards (superseding November 2024 Initial Public Draft):
#   - Tables 2–3 (Digital Signatures) and Key-Establishment transition tables:
#     ALL approved quantum-vulnerable public-key algorithms (both 112-bit and
#     >=128-bit classical security) are deprecated after 2030 and disallowed
#     after 2035. (The Final Oct 2026 text removed the Nov 2024 IPD exemption
#     that had left >=128-bit public-key algorithms undeprecated until 2035.)
#   - Table 1 / symmetric guidance & SP 800-131A: >=128-bit symmetric ciphers
#     and hashes are not scheduled for post-quantum transition; 112-bit
#     symmetric/hash parameters (e.g. SHA-224) are deprecated after 2030.
nist_8547_deprecation_year := 2030

# ---------------------------------------------------------------------------
# NIST post-quantum algorithms (FIPS 203, FIPS 204, FIPS 205, SP 800-208)
# ---------------------------------------------------------------------------

# ML-KEM-512, ML-KEM-768 and ML-KEM-1024 (FIPS 203, August 2024).
kem_oids := {
	"2.16.840.1.101.3.4.4.1",
	"2.16.840.1.101.3.4.4.2",
	"2.16.840.1.101.3.4.4.3",
}

cnsa_kem_oids := {"2.16.840.1.101.3.4.4.3"}

# ML-DSA (FIPS 204, August 2024: .17-.19 pure, .32-.34 HashML-DSA) and
# SLH-DSA (FIPS 205, August 2024: .20-.31 pure, .35-.46 HashSLH-DSA).
signature_oids := {
	"2.16.840.1.101.3.4.3.17",
	"2.16.840.1.101.3.4.3.18",
	"2.16.840.1.101.3.4.3.19",
	"2.16.840.1.101.3.4.3.20",
	"2.16.840.1.101.3.4.3.21",
	"2.16.840.1.101.3.4.3.22",
	"2.16.840.1.101.3.4.3.23",
	"2.16.840.1.101.3.4.3.24",
	"2.16.840.1.101.3.4.3.25",
	"2.16.840.1.101.3.4.3.26",
	"2.16.840.1.101.3.4.3.27",
	"2.16.840.1.101.3.4.3.28",
	"2.16.840.1.101.3.4.3.29",
	"2.16.840.1.101.3.4.3.30",
	"2.16.840.1.101.3.4.3.31",
	"2.16.840.1.101.3.4.3.32",
	"2.16.840.1.101.3.4.3.33",
	"2.16.840.1.101.3.4.3.34",
	"2.16.840.1.101.3.4.3.35",
	"2.16.840.1.101.3.4.3.36",
	"2.16.840.1.101.3.4.3.37",
	"2.16.840.1.101.3.4.3.38",
	"2.16.840.1.101.3.4.3.39",
	"2.16.840.1.101.3.4.3.40",
	"2.16.840.1.101.3.4.3.41",
	"2.16.840.1.101.3.4.3.42",
	"2.16.840.1.101.3.4.3.43",
	"2.16.840.1.101.3.4.3.44",
	"2.16.840.1.101.3.4.3.45",
	"2.16.840.1.101.3.4.3.46",
}

# CNSA 2.0 ML-DSA-87 (FIPS 204): pure (.19) and HashML-DSA-87 (.34).
cnsa_mldsa_oids := {
	"2.16.840.1.101.3.4.3.19",
	"2.16.840.1.101.3.4.3.34",
}

# Stateful hash-based signatures (NIST SP 800-208, October 2020; RFC 9708; RFC 9802):
# HSS/LMS, XMSS and XMSS^MT. Approved for CNSA 2.0 software/firmware signing.
stateful_hbs_oids := {
	"1.2.840.113549.1.9.16.3.17", # id-alg-hss-lms-hashsig (RFC 9708 / RFC 9802)
	"1.3.6.1.5.5.7.6.34", # id-alg-xmss-hashsig (RFC 9802)
	"1.3.6.1.5.5.7.6.35", # id-alg-xmssmt-hashsig (RFC 9802)
}

stateful_hbs_names := {"LMS", "HSSLMS", "XMSS", "XMSSMT", "XMSS^MT"}

# ---------------------------------------------------------------------------
# Hybrid KEMs and composite ML-DSA signatures
# ---------------------------------------------------------------------------

# IETF RFC 10024 (TLS 1.3 PQ/T Hybrid Key Agreement) / IANA TLS Supported Groups:
#   X25519MLKEM768 (0x11EC), SecP256r1MLKEM768 (0x11EB), SecP384r1MLKEM1024 (0x11ED)
# plus common registry spellings (compact uppercase: hyphens/underscores/spaces removed).
hybrid_kem_tls_names := {
	"X25519MLKEM768",
	"SECP256R1MLKEM768",
	"SECP384R1MLKEM1024",
	"X448MLKEM1024",
	"P256MLKEM768",
	"P384MLKEM1024",
	"ECDHP256MLKEM768",
	"ECDHP384MLKEM1024",
}

# IETF LAMPS draft-ietf-lamps-pq-composite-kem (PKIX id-alg arc 1.3.6.1.5.5.7.6.55-.66).
composite_kem_oids := {
	"1.3.6.1.5.5.7.6.55",
	"1.3.6.1.5.5.7.6.56",
	"1.3.6.1.5.5.7.6.57",
	"1.3.6.1.5.5.7.6.58",
	"1.3.6.1.5.5.7.6.59",
	"1.3.6.1.5.5.7.6.60",
	"1.3.6.1.5.5.7.6.61",
	"1.3.6.1.5.5.7.6.62",
	"1.3.6.1.5.5.7.6.63", # id-MLKEM1024-ECDH-P384-SHA3-256 (CNSA-grade parameters)
	"1.3.6.1.5.5.7.6.64",
	"1.3.6.1.5.5.7.6.65",
	"1.3.6.1.5.5.7.6.66",
}

cnsa_composite_kem_oids := {"1.3.6.1.5.5.7.6.63"}

# IETF LAMPS draft-ietf-lamps-pq-composite-sigs / RFC 10082 (1.3.6.1.5.5.7.6.37-.54).
composite_signature_oids := {
	"1.3.6.1.5.5.7.6.37",
	"1.3.6.1.5.5.7.6.38",
	"1.3.6.1.5.5.7.6.39",
	"1.3.6.1.5.5.7.6.40",
	"1.3.6.1.5.5.7.6.41",
	"1.3.6.1.5.5.7.6.42",
	"1.3.6.1.5.5.7.6.43",
	"1.3.6.1.5.5.7.6.44",
	"1.3.6.1.5.5.7.6.45",
	"1.3.6.1.5.5.7.6.46",
	"1.3.6.1.5.5.7.6.47",
	"1.3.6.1.5.5.7.6.48",
	"1.3.6.1.5.5.7.6.49", # id-MLDSA87-ECDSA-P384-SHA512 (CNSA-grade parameters)
	"1.3.6.1.5.5.7.6.50",
	"1.3.6.1.5.5.7.6.51",
	"1.3.6.1.5.5.7.6.52",
	"1.3.6.1.5.5.7.6.53",
	"1.3.6.1.5.5.7.6.54",
}

cnsa_composite_signature_oids := {"1.3.6.1.5.5.7.6.49"}

hybrid_kem_primitives := {"kem", "key-agree", "combiner", "other", "unknown"}

composite_sig_primitives := {"signature", "combiner", "other", "unknown"}

hybrid_kem_partners := {"X25519", "X448", "P256", "P384", "P521", "SECP256R1", "SECP384R1", "BRAINPOOL", "RSA", "ECDH"}

composite_sig_partners := {"RSA", "ECDSA", "ED25519", "ED448"}

# ---------------------------------------------------------------------------
# Classical public-key and symmetric/hash tables
# ---------------------------------------------------------------------------

classical_names := {"RSA", "DSA", "DH", "FFDH", "EC", "ECDH", "ECDSA", "X25519", "X448", "XDH", "ECMQV", "ED25519", "ED448", "ELGAMAL"}
classical_families := {"FFDH", "DSA", "ECDH", "MQV", "ECDSA", "EdDSA", "ElGamal", "ECIES", "RSAES-OAEP", "RSAES-PKCS1", "RSASSA-PKCS1", "RSASSA-PSS"}
symmetric_primitives := {"ae", "block-cipher", "stream-cipher", "hash", "mac", "kdf", "drbg", "xof", "key-wrap"}
cipher_primitives := {"ae", "block-cipher", "stream-cipher", "key-wrap"}
hash_mac_primitives := {"hash", "mac", "xof"}
cnsa_non_assessed_primitives := {"kdf", "drbg"}

# AES-256 OIDs (NIST CSOR 2.16.840.1.101.3.4.1.41-.48: ECB, CBC, OFB, CFB, Wrap, GCM, CCM, Wrap-Pad).
aes_256_oids := {
	"2.16.840.1.101.3.4.1.41",
	"2.16.840.1.101.3.4.1.42",
	"2.16.840.1.101.3.4.1.43",
	"2.16.840.1.101.3.4.1.44",
	"2.16.840.1.101.3.4.1.45",
	"2.16.840.1.101.3.4.1.46",
	"2.16.840.1.101.3.4.1.47",
	"2.16.840.1.101.3.4.1.48",
}

# CNSA 2.0 approved hashes and HMACs (FIPS 180-4 SHA-384 and SHA-512).
cnsa_hash_names := {
	"SHA-384",
	"SHA384",
	"SHA-512",
	"SHA512",
	"HMAC-SHA-384",
	"HMAC-SHA384",
	"HMACSHA384",
	"HMAC-SHA-512",
	"HMAC-SHA512",
	"HMACSHA512",
}

cnsa_hash_oids := {
	"2.16.840.1.101.3.4.2.2", # SHA-384
	"2.16.840.1.101.3.4.2.3", # SHA-512
	"1.2.840.113549.2.10", # HMAC-SHA-384
	"1.2.840.113549.2.11", # HMAC-SHA-512
}

# 112-bit hashes (NIST SP 800-57 / SP 800-131A / IR 8547): 224-bit digests have
# 112-bit collision resistance and are deprecated after 2030.
hash_112_names := {"SHA-224", "SHA224", "SHA3-224", "SHA-512/224", "SHA512/224", "HMAC-SHA-224", "HMAC-SHA224", "HMACSHA224"}

hash_112_oids := {
	"2.16.840.1.101.3.4.2.4", # SHA-224
	"2.16.840.1.101.3.4.2.5", # SHA-512/224
	"2.16.840.1.101.3.4.2.7", # SHA3-224
	"1.2.840.113549.2.8", # HMAC-SHA-224
}

# Approved >=128-bit hashes and MACs under NIST IR 8547 (not scheduled for transition).
approved_hash_128_plus_names := {
	"SHA-256",
	"SHA256",
	"SHA-384",
	"SHA384",
	"SHA-512",
	"SHA512",
	"SHA-512/256",
	"SHA512/256",
	"SHA3-256",
	"SHA3-384",
	"SHA3-512",
	"SHAKE128",
	"SHAKE256",
	"SHAKE-128",
	"SHAKE-256",
	"BLAKE2B",
	"BLAKE2S",
	"BLAKE2B-256",
	"BLAKE2B-512",
	"BLAKE2S-256",
	"HMAC-SHA-256",
	"HMAC-SHA256",
	"HMACSHA256",
	"HMAC-SHA-384",
	"HMAC-SHA384",
	"HMACSHA384",
	"HMAC-SHA-512",
	"HMAC-SHA512",
	"HMACSHA512",
}

# Curves at the 112-bit classical security level (NIST P-224 / secp224r1).
curves_112 := {"P-224", "SECP224R1", "SECP224K1", "BRAINPOOLP224R1", "SECT233K1", "SECT233R1"}

is_classical_name(name) if upper(name) in classical_names

# "EC-P-256", "ECDSA-P-384-SHA-384": the curve follows the scheme.
is_classical_name(name) if name_head(name) in curve_heads

is_classical_name(name) if {
	some suffix in {"WITHRSA", "WITHECDSA", "WITHDSA"}
	endswith(upper(name), suffix)
}

is_classical_name(name) if {
	some prefix in {"RSASSA-", "RSAES-", "RSA-", "ECDSA-", "DSA-"}
	startswith(upper(name), prefix)
}

is_classical_name(name) if upper(name) in {"RSA-OAEP", "ECIES"}

# PKCS #1 (RSA), ANSI X9.62 (elliptic curves), DSA and DH arcs, and the
# X25519, X448, Ed25519 and Ed448 identifiers (RFC 8410). Other tools name
# these assets freely, for example "RSA-2048", so the OID decides.
classical_oid_arcs := {"1.2.840.113549.1.1.", "1.2.840.10045.", "1.2.840.10040.4.", "1.2.840.10046.2."}
classical_oids := {"1.3.101.110", "1.3.101.111", "1.3.101.112", "1.3.101.113"}

is_classical_oid(oid) if oid in classical_oids

is_classical_oid(oid) if {
	some arc in classical_oid_arcs
	startswith(oid, arc)
}

post_quantum_primitives := {"kem", "signature"}

# Classical weakness (NIST SP 800-131A Rev. 2, March 2019, Sections 2–4):
# algorithms an attacker can break today, without a quantum computer. Matched
# by registry name or family and by OID; key sizes come from
# `parameterSetIdentifier` or the name ("RSA-1024"). HMAC-SHA-1, PBKDF2 with
# SHA-1 and SHA1PRNG are not listed: they do not rely on SHA-1's collision
# resistance.

# MD2, MD4, MD5 and SHA-1 as hash functions.
weak_hash_names := {"MD2", "MD4", "MD5", "SHA-0", "SHA0", "SHA-1", "SHA1"}
weak_hash_oids := {"1.2.840.113549.2.2", "1.2.840.113549.2.4", "1.2.840.113549.2.5", "1.3.14.3.2.26"}

# md2-, md4-, md5- and sha1WithRSAEncryption, dsa-with-sha1, ecdsa-with-SHA1, sha1WithRSA (OIW).
weak_signature_oids := {
	"1.2.840.113549.1.1.2",
	"1.2.840.113549.1.1.3",
	"1.2.840.113549.1.1.4",
	"1.2.840.113549.1.1.5",
	"1.2.840.10040.4.3",
	"1.2.840.10045.4.1",
	"1.3.14.3.2.29",
}

weak_signature_prefixes := {"SHA1WITH", "SHA-1WITH", "MD5WITH", "MD2WITH"}

weak_signature_suffixes := {"-SHA-1", "-SHA1", "-MD5", "-MD2"}

# DES, triple DES, RC2, RC4 and Blowfish, by the name before any mode
# ("DESede/CBC/PKCS5Padding", "DES-CBC") or by OID.
weak_cipher_names := {"DES", "3DES", "DESEDE", "TDEA", "TRIPLEDES", "RC2", "RC4", "ARC4", "ARCFOUR", "BLOWFISH"}
weak_cipher_oids := {"1.3.14.3.2.6", "1.3.14.3.2.7", "1.2.840.113549.3.7", "1.2.840.113549.3.2", "1.2.840.113549.3.4", "1.3.6.1.4.1.3029.1.2"}

# RSA, DSA and finite-field Diffie-Hellman need 2048-bit keys; elliptic curves 224 bits.
small_modulus_heads := {"RSA", "DSA", "DH", "FFDH", "ELGAMAL"}
small_modulus_families := {"RSA", "DSA", "DH", "FFDH", "ElGamal", "RSAES-OAEP", "RSAES-PKCS1", "RSASSA-PKCS1", "RSASSA-PSS"}
curve_heads := {"EC", "ECDH", "ECDSA", "ECIES", "ECMQV"}
curve_families := {"EC", "ECDH", "ECDSA", "ECIES", "ECMQV"}
weak_curves := {"P-192", "SECP192R1", "SECP192K1", "PRIME192V1", "SECP160R1", "SECP160R2", "SECP160K1", "SECP128R1", "SECP112R1", "SECT163K1", "SECT163R2", "BRAINPOOLP160R1", "BRAINPOOLP192R1"}

# Non-cryptographic random number generators.
weak_random_names := {"JAVA.UTIL.RANDOM", "RANDOM", "THREADLOCALRANDOM", "JAVA.UTIL.CONCURRENT.THREADLOCALRANDOM", "SPLITTABLERANDOM", "MATH.RANDOM", "KOTLIN.RANDOM.RANDOM"}

# ---------------------------------------------------------------------------
# Component property helpers (no regex builtins)
# ---------------------------------------------------------------------------

# The algorithm part of a name, before a mode or padding: "DESede/CBC" -> "DESEDE".
name_head(name) := split(split(upper(name), "/")[0], "-")[0]

compact_upper(name) := replace(replace(replace(replace(upper(name), "-", ""), "_", ""), " ", ""), "/", "")

strip_composite_prefix(text) := trim_prefix(trim_prefix(text, "COMPSIG"), "ID")

algorithm_family(c) := upper(c.cryptoProperties.algorithmProperties.algorithmFamily)

# A non-empty string of digits. `trim` instead of `regex.match`, which would
# compile RE2 into policy.wasm and more than double its size.
is_digits(text) if {
	is_string(text)
	text != ""
	trim(text, "0123456789") == ""
}

# Key size in bits, from `parameterSetIdentifier` or the second part of the name.
key_bits(c) := to_number(p) if {
	p := c.cryptoProperties.algorithmProperties.parameterSetIdentifier
	is_digits(p)
} else := to_number(part) if {
	part := split(c.name, "-")[1]
	is_digits(part)
}

is_small_modulus(c) if name_head(c.name) in small_modulus_heads

is_small_modulus(c) if c.cryptoProperties.algorithmProperties.algorithmFamily in small_modulus_families

is_curve(c) if name_head(c.name) in curve_heads

is_curve(c) if c.cryptoProperties.algorithmProperties.algorithmFamily in curve_families

# `ellipticCurve` (CycloneDX 1.7), else `curve` (1.6).
curve_name(c) := upper(curve) if curve := c.cryptoProperties.algorithmProperties.ellipticCurve

else := upper(c.cryptoProperties.algorithmProperties.curve)

has_weak_curve(c) if {
	some curve in weak_curves
	contains(upper(c.name), curve)
}

has_weak_curve(c) if {
	parts := split(curve_name(c), "/")
	parts[count(parts) - 1] in weak_curves
}

has_112_curve(c) if {
	some curve in curves_112
	contains(upper(c.name), curve)
}

has_112_curve(c) if {
	parts := split(curve_name(c), "/")
	parts[count(parts) - 1] in curves_112
}

is_weak_signature(c) if c.cryptoProperties.oid in weak_signature_oids

is_weak_signature(c) if {
	some prefix in weak_signature_prefixes
	startswith(upper(c.name), prefix)
}

is_weak_signature(c) if {
	c.cryptoProperties.algorithmProperties.primitive == "signature"
	some suffix in weak_signature_suffixes
	endswith(upper(c.name), suffix)
}

# `PBEWithMD5AndDES`, `PBEWithSHA1AndRC2_40`: the JCA names of PKCS #5 v1.5 and PKCS #12 schemes.
is_weak_pbe(c) if {
	startswith(upper(c.name), "PBEWITH")
	some weak in {"DES", "RC2", "RC4", "MD2", "MD5"}
	contains(upper(c.name), weak)
}

is_weak_random(c) if upper(c.name) in weak_random_names

is_weak_random(c) if {
	startswith(c.name, "random.")
	c.name != "random.SystemRandom"
}

# Hybrid KEM and composite signature matching.
primitive_allows(c, allowed) if {
	p := c.cryptoProperties.algorithmProperties.primitive
	p in allowed
}

primitive_allows(c, _) if {
	not c.cryptoProperties.algorithmProperties.primitive
}

primitive_allows(c, _) if {
	c.cryptoProperties.algorithmProperties.primitive == ""
}

is_hybrid_kem(c) if {
	primitive_allows(c, hybrid_kem_primitives)
	c.cryptoProperties.oid in composite_kem_oids
}

is_hybrid_kem(c) if {
	primitive_allows(c, hybrid_kem_primitives)
	compact_upper(c.name) in hybrid_kem_tls_names
}

is_hybrid_kem(c) if {
	primitive_allows(c, hybrid_kem_primitives)
	s := strip_composite_prefix(compact_upper(c.name))
	some mlkem in {"MLKEM768", "MLKEM1024"}
	contains(s, mlkem)
	s != mlkem
	some partner in hybrid_kem_partners
	contains(s, partner)
}

is_cnsa_hybrid_kem(c) if {
	is_hybrid_kem(c)
	c.cryptoProperties.oid in cnsa_composite_kem_oids
}

is_cnsa_hybrid_kem(c) if {
	is_hybrid_kem(c)
	s := compact_upper(c.name)
	contains(s, "MLKEM1024")
	not contains(s, "BRAINPOOL")
	some curve in {"P384", "SECP384R1"}
	contains(s, curve)
}

is_composite_signature(c) if {
	primitive_allows(c, composite_sig_primitives)
	c.cryptoProperties.oid in composite_signature_oids
}

is_composite_signature(c) if {
	primitive_allows(c, composite_sig_primitives)
	s := strip_composite_prefix(compact_upper(c.name))
	some mldsa in {"MLDSA44", "MLDSA65", "MLDSA87"}
	contains(s, mldsa)
	some partner in composite_sig_partners
	contains(s, partner)
}

is_cnsa_composite_signature(c) if {
	is_composite_signature(c)
	c.cryptoProperties.oid in cnsa_composite_signature_oids
}

is_cnsa_composite_signature(c) if {
	is_composite_signature(c)
	s := compact_upper(c.name)
	contains(s, "MLDSA87")
	contains(s, "ECDSA")
	not contains(s, "BRAINPOOL")
	some curve in {"P384", "SECP384R1"}
	contains(s, curve)
	some digest in {"SHA384", "SHA512"}
	contains(s, digest)
}

# Stateful hash-based signatures (LMS / HSS-LMS / XMSS / XMSS^MT, SP 800-208).
is_stateful_hbs(c) if {
	primitive_allows(c, {"signature", "other", "unknown"})
	c.cryptoProperties.oid in stateful_hbs_oids
}

is_stateful_hbs(c) if {
	primitive_allows(c, {"signature", "other", "unknown"})
	s := compact_upper(c.name)
	s in stateful_hbs_names
}

is_stateful_hbs(c) if {
	primitive_allows(c, {"signature", "other", "unknown"})
	s := compact_upper(c.name)
	some prefix in {"LMS", "HSSLMS", "XMSS"}
	startswith(s, prefix)
	contains(upper(c.name), "-")
}

# Standalone NIST PQC by name (for BOMs that omit OID and nistQuantumSecurityLevel). Every
# parameter set is quantum-safe, so a name without one (`ML-KEM`, the JCA family name) is too;
# CNSA 2.0 asks for the parameter set and checks it separately.
is_ml_kem_name(c) if {
	primitive_allows(c, {"kem"})
	compact_upper(c.name) in {"MLKEM", "MLKEM512", "MLKEM768", "MLKEM1024"}
}

is_ml_dsa_or_slh_dsa_name(c) if {
	primitive_allows(c, {"signature"})
	s := compact_upper(c.name)
	s in {"MLDSA", "MLDSA44", "MLDSA65", "MLDSA87", "HASHMLDSA", "HASHMLDSA44", "HASHMLDSA65", "HASHMLDSA87"}
}

is_ml_dsa_or_slh_dsa_name(c) if {
	primitive_allows(c, {"signature"})
	startswith(compact_upper(c.name), "SLHDSA")
}

# CNSA 2.0 pure PQC checks.
is_cnsa_kem(c) if {
	primitive_allows(c, {"kem"})
	c.cryptoProperties.oid in cnsa_kem_oids
}

is_cnsa_kem(c) if {
	primitive_allows(c, {"kem"})
	compact_upper(c.name) == "MLKEM1024"
}

is_cnsa_signature(c) if {
	primitive_allows(c, {"signature"})
	c.cryptoProperties.oid in cnsa_mldsa_oids
}

is_cnsa_signature(c) if {
	primitive_allows(c, {"signature"})
	compact_upper(c.name) in {"MLDSA87", "HASHMLDSA87"}
}

is_cnsa_signature(c) if is_stateful_hbs(c)

# CNSA 2.0 symmetric (AES-256) and hash (SHA-384 / SHA-512) checks.
is_cnsa_aes_256(c) if c.cryptoProperties.oid in aes_256_oids

is_cnsa_aes_256(c) if {
	name_head(c.name) in {"AES", "AES256"}
	key_bits(c) == 256
}

is_cnsa_aes_256(c) if {
	name_head(c.name) in {"AES", "AES256"}
	c.cryptoProperties.algorithmProperties.classicalSecurityLevel == 256
}

is_cnsa_aes_256(c) if {
	algorithm_family(c) == "AES"
	key_bits(c) == 256
}

is_cnsa_aes_256(c) if {
	algorithm_family(c) == "AES"
	c.cryptoProperties.algorithmProperties.classicalSecurityLevel == 256
}

is_cnsa_aes_256(c) if {
	startswith(compact_upper(c.name), "AES256")
}

is_cnsa_hash(c) if c.cryptoProperties.oid in cnsa_hash_oids

is_cnsa_hash(c) if upper(c.name) in cnsa_hash_names

# 112-bit classical security detection (for NIST IR 8547 messaging and symmetric/hash deprecation).
is_112_bit_hash(c) if upper(c.name) in hash_112_names

is_112_bit_hash(c) if c.cryptoProperties.oid in hash_112_oids

is_112_bit_symmetric(c) if {
	c.cryptoProperties.algorithmProperties.primitive in symmetric_primitives
	c.cryptoProperties.algorithmProperties.classicalSecurityLevel == 112
}

is_112_bit_symmetric(c) if is_112_bit_hash(c)

is_112_bit_public_key(c) if {
	not c.cryptoProperties.algorithmProperties.primitive in symmetric_primitives
	c.cryptoProperties.algorithmProperties.classicalSecurityLevel == 112
}

is_112_bit_public_key(c) if {
	is_small_modulus(c)
	bits := key_bits(c)
	bits >= 2048
	bits < 3072
}

is_112_bit_public_key(c) if {
	is_curve(c)
	bits := key_bits(c)
	bits >= 224
	bits < 256
}

is_112_bit_public_key(c) if {
	is_curve(c)
	has_112_curve(c)
}

# Approved >=128-bit symmetric ciphers and hashes under NIST IR 8547.
is_approved_symmetric_128_plus(c) if {
	primitive_allows(c, cipher_primitives)
	name_head(c.name) in {"AES", "AES128", "AES192", "AES256", "CHACHA20", "CHACHA"}
}

is_approved_symmetric_128_plus(c) if {
	primitive_allows(c, cipher_primitives)
	algorithm_family(c) in {"AES", "CHACHA20"}
}

is_approved_symmetric_128_plus(c) if {
	primitive_allows(c, hash_mac_primitives)
	upper(c.name) in approved_hash_128_plus_names
}

is_approved_symmetric_128_plus(c) if {
	c.cryptoProperties.algorithmProperties.primitive in cipher_primitives
	c.cryptoProperties.algorithmProperties.classicalSecurityLevel >= 128
}

is_approved_symmetric_128_plus(c) if {
	c.cryptoProperties.algorithmProperties.primitive in hash_mac_primitives
	c.cryptoProperties.algorithmProperties.classicalSecurityLevel >= 128
}

is_approved_symmetric_128_plus(c) if {
	c.cryptoProperties.algorithmProperties.primitive in cipher_primitives
	c.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel >= 1
}

is_approved_symmetric_128_plus(c) if {
	c.cryptoProperties.algorithmProperties.primitive in hash_mac_primitives
	c.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel >= 1
}

# Why an algorithm is broken today; undefined when it is not.
weakness(c) := "SHA-1 or MD5 signature: SHA-1 and MD5 collisions are practical, so signatures over them can be forged" if {
	is_weak_signature(c)
} else := "SHA-1 is broken: practical collisions (SHAttered, 2017) defeat its use in signatures and anywhere collision resistance matters" if {
	upper(c.name) in {"SHA-1", "SHA1"}
} else := "SHA-1 is broken: practical collisions (SHAttered, 2017) defeat its use in signatures and anywhere collision resistance matters" if {
	c.cryptoProperties.oid == "1.3.14.3.2.26"
} else := "SHA-1 is broken: practical collisions (SHAttered, 2017) defeat its use in signatures and anywhere collision resistance matters" if {
	algorithm_family(c) == "SHA-1"
} else := "MD2, MD4, MD5 and SHA-0 are broken: collisions take seconds" if {
	upper(c.name) in weak_hash_names
} else := "MD2, MD4, MD5 and SHA-0 are broken: collisions take seconds" if {
	c.cryptoProperties.oid in weak_hash_oids
} else := "MD2, MD4, MD5 and SHA-0 are broken: collisions take seconds" if {
	algorithm_family(c) in weak_hash_names
} else := "DES, triple DES, RC2, RC4 and Blowfish are broken or disallowed: short keys, 64-bit blocks (Sweet32) or keystream biases" if {
	name_head(c.name) in weak_cipher_names
} else := "DES, triple DES, RC2, RC4 and Blowfish are broken or disallowed: short keys, 64-bit blocks (Sweet32) or keystream biases" if {
	c.cryptoProperties.oid in weak_cipher_oids
} else := "DES, triple DES, RC2, RC4 and Blowfish are broken or disallowed: short keys, 64-bit blocks (Sweet32) or keystream biases" if {
	algorithm_family(c) in weak_cipher_names
} else := "Password-based encryption with DES, RC2, RC4, MD2 or MD5 (PKCS #5 v1.5, PKCS #12) is broken or disallowed" if {
	is_weak_pbe(c)
} else := "RSA, DSA and Diffie-Hellman keys under 2048 bits are breakable today" if {
	is_small_modulus(c)
	key_bits(c) < 2048
} else := "Elliptic curves under 224 bits are breakable today" if {
	is_curve(c)
	key_bits(c) < 224
} else := "Elliptic curves under 224 bits are breakable today" if {
	has_weak_curve(c)
} else := concat("", [
	"Predictable generator feeds ",
	concat(", ", sort(weak_random_uses(c))),
	weak_random_suffix(c),
]) if {
	is_weak_random(c)
	count(weak_random_uses(c)) > 0
} else := "Not a cryptographic random number generator: its output is predictable" if {
	is_weak_random(c)
}

# gerion-cbom reports a non-cryptographic generator only where its output reaches a
# security use, and names the use in the occurrence context, for example
# "predictable generator feeds a session token".
# A static commons-lang3 `RandomStringUtils` draw whose library version is unknown adds
# a qualifier to its use; the reason names each use once and keeps the qualifier only
# when every use carries it.
weak_random_use_prefix := "predictable generator feeds "

weak_random_qualifier := " (predictable before commons-lang3 3.16)"

weak_random_contexts(c) := {trim_prefix(o.additionalContext, weak_random_use_prefix) |
	some o in c.evidence.occurrences
	startswith(o.additionalContext, weak_random_use_prefix)
}

weak_random_uses(c) := {trim_suffix(u, weak_random_qualifier) | some u in weak_random_contexts(c)}

weak_random_suffix(c) := weak_random_qualifier if {
	every u in weak_random_contexts(c) {
		endswith(u, weak_random_qualifier)
	}
} else := ""

# A known crypto call whose algorithm the scanner could not resolve
# (`unresolved-<role>`). It is never safe or out of scope: a person must look.
is_unresolved(c) if {
	some p in c.properties
	p.name == "gerion:cbom:unresolved"
	p.value == "true"
}

# ---------------------------------------------------------------------------
# Base (default) classification
# ---------------------------------------------------------------------------

# The NIST quantum security level comes first (CycloneDX 1.6+). Classical
# public-key schemes report 0; NIST post-quantum KEMs and signatures report 1 to 5.
base_classification(c) := "unknown" if {
	is_unresolved(c)
} else := "weak" if {
	weakness(c)
} else := "quantum-vulnerable" if {
	c.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel == 0
	not c.cryptoProperties.algorithmProperties.primitive in symmetric_primitives
} else := "quantum-safe" if {
	c.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel >= 1
	c.cryptoProperties.algorithmProperties.primitive in post_quantum_primitives
} else := "quantum-safe" if {
	is_hybrid_kem(c)
} else := "quantum-safe" if {
	is_composite_signature(c)
} else := "quantum-safe" if {
	is_stateful_hbs(c)
} else := "quantum-safe" if {
	c.cryptoProperties.oid in kem_oids
	c.cryptoProperties.algorithmProperties.primitive == "kem"
} else := "quantum-safe" if {
	c.cryptoProperties.oid in signature_oids
	c.cryptoProperties.algorithmProperties.primitive == "signature"
} else := "quantum-safe" if {
	is_ml_kem_name(c)
} else := "quantum-safe" if {
	is_ml_dsa_or_slh_dsa_name(c)
} else := "quantum-vulnerable" if {
	is_classical_name(c.name)
} else := "quantum-vulnerable" if {
	c.cryptoProperties.algorithmProperties.algorithmFamily in classical_families
} else := "quantum-vulnerable" if {
	is_classical_oid(c.cryptoProperties.oid)
} else := "na" if {
	c.cryptoProperties.algorithmProperties.primitive in symmetric_primitives
} else := "unknown"

# ---------------------------------------------------------------------------
# Profile-aware classification, reasons, deadlines and requirements
# ---------------------------------------------------------------------------

classification(c) := base_classification(c) if {
	active_profile == "default"
} else := nist_8547_classification(c) if {
	active_profile == "nist-ir-8547"
} else := cnsa_classification(c) if {
	active_profile == "cnsa-2.0"
}

nist_8547_classification(c) := "unknown" if {
	is_unresolved(c)
} else := "weak" if {
	weakness(c)
} else := "quantum-vulnerable" if {
	is_112_bit_symmetric(c)
} else := "quantum-safe" if {
	is_approved_symmetric_128_plus(c)
} else := base_classification(c)

is_cnsa_cipher_candidate(c) if {
	c.cryptoProperties.algorithmProperties.primitive in cipher_primitives
}

is_cnsa_cipher_candidate(c) if {
	primitive_allows(c, cipher_primitives)
	name_head(c.name) in {"AES", "AES128", "AES192", "CHACHA20", "CHACHA", "CAMELLIA", "SM4", "ARIA", "SEED"}
}

is_cnsa_hash_candidate(c) if {
	c.cryptoProperties.algorithmProperties.primitive in hash_mac_primitives
}

is_cnsa_hash_candidate(c) if {
	primitive_allows(c, hash_mac_primitives)
	upper(c.name) in approved_hash_128_plus_names
}

is_cnsa_hash_candidate(c) if is_112_bit_hash(c)

cnsa_classification(c) := "unknown" if {
	is_unresolved(c)
} else := "weak" if {
	weakness(c)
} else := "quantum-safe" if {
	is_cnsa_hybrid_kem(c)
} else := "quantum-safe" if {
	is_cnsa_composite_signature(c)
} else := "quantum-safe" if {
	is_cnsa_kem(c)
} else := "quantum-safe" if {
	is_cnsa_signature(c)
} else := "quantum-safe" if {
	is_cnsa_aes_256(c)
} else := "quantum-safe" if {
	is_cnsa_hash(c)
} else := "quantum-vulnerable" if {
	# Non-CNSA hybrids and lower-parameter PQC (ML-KEM-512/768, ML-DSA-44/65, SLH-DSA).
	base_classification(c) == "quantum-safe"
} else := "quantum-vulnerable" if {
	base_classification(c) == "quantum-vulnerable"
} else := "na" if {
	c.cryptoProperties.algorithmProperties.primitive in cnsa_non_assessed_primitives
} else := "quantum-vulnerable" if {
	is_cnsa_cipher_candidate(c)
} else := "quantum-vulnerable" if {
	is_cnsa_hash_candidate(c)
} else := "unknown"

# Default / base reasons.
base_reason(c, "weak") := weakness(c)

base_reason(c, "quantum-vulnerable") := "NIST quantum security level 0: Shor's algorithm breaks classical public-key cryptography" if {
	c.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel == 0
} else := "Classical public-key algorithm by name; Shor's algorithm breaks it" if {
	is_classical_name(c.name)
} else := "Classical public-key algorithm family; Shor's algorithm breaks it" if {
	c.cryptoProperties.algorithmProperties.algorithmFamily in classical_families
} else := "Classical public-key algorithm by OID; Shor's algorithm breaks it"

base_reason(c, "quantum-safe") := "NIST post-quantum algorithm by its NIST quantum security level" if {
	c.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel >= 1
	c.cryptoProperties.algorithmProperties.primitive in post_quantum_primitives
} else := "Hybrid post-quantum key exchange (ML-KEM + classical), quantum-safe for confidentiality" if {
	is_hybrid_kem(c)
} else := "Composite post-quantum signature (ML-DSA + classical)" if {
	is_composite_signature(c)
} else := "Stateful hash-based signature (NIST SP 800-208: LMS/XMSS)" if {
	is_stateful_hbs(c)
} else := "ML-KEM key encapsulation (FIPS 203), identified by OID" if {
	c.cryptoProperties.oid in kem_oids
} else := "ML-DSA or SLH-DSA signature (FIPS 204/205), identified by OID" if {
	c.cryptoProperties.oid in signature_oids
} else := "ML-KEM key encapsulation (FIPS 203), identified by name" if {
	is_ml_kem_name(c)
} else := "ML-DSA or SLH-DSA signature (FIPS 204/205), identified by name"

base_reason(_, "na") := "Symmetric or hash primitive: outside this public-key policy"

base_reason(c, "unknown") := "Algorithm chosen at runtime; inspect the occurrence" if {
	is_unresolved(c)
} else := "Not identified as a NIST post-quantum or a classical public-key algorithm; review it"

# Profile-aware reasons.
reason(c, result) := base_reason(c, result) if {
	active_profile == "default"
} else := nist_8547_reason(c, result) if {
	active_profile == "nist-ir-8547"
} else := cnsa_reason(c, result) if {
	active_profile == "cnsa-2.0"
}

nist_8547_reason(c, "quantum-vulnerable") := "112-bit symmetric or hash security is deprecated after 2030 under NIST IR 8547" if {
	is_112_bit_symmetric(c)
} else := base_reason(c, "quantum-vulnerable")

nist_8547_reason(c, "quantum-safe") := "Approved >=128-bit symmetric or hash algorithm; not subject to post-quantum transition under NIST IR 8547" if {
	is_approved_symmetric_128_plus(c)
} else := base_reason(c, "quantum-safe")

nist_8547_reason(c, result) := base_reason(c, result) if {
	not result in {"quantum-vulnerable", "quantum-safe"}
}

cnsa_reason(c, "weak") := weakness(c)

cnsa_reason(c, "quantum-safe") := "CNSA 2.0 hybrid KEM built on ML-KEM-1024 and P-384" if {
	is_cnsa_hybrid_kem(c)
} else := "CNSA 2.0 composite signature built on ML-DSA-87, ECDSA P-384 and SHA-512" if {
	is_cnsa_composite_signature(c)
} else := "CNSA 2.0 key encapsulation (ML-KEM-1024, FIPS 203)" if {
	is_cnsa_kem(c)
} else := "CNSA 2.0 stateful hash-based signature (LMS/XMSS, NIST SP 800-208)" if {
	is_stateful_hbs(c)
} else := "CNSA 2.0 digital signature (ML-DSA-87, FIPS 204)" if {
	is_cnsa_signature(c)
} else := "CNSA 2.0 symmetric cipher (AES-256, FIPS 197)" if {
	is_cnsa_aes_256(c)
} else := "CNSA 2.0 cryptographic hash (SHA-384 or SHA-512, FIPS 180-4)"

cnsa_reason(c, "quantum-vulnerable") := "below CNSA 2.0 parameters" if {
	base_classification(c) == "quantum-safe"
} else := "below CNSA 2.0 parameters" if {
	is_cnsa_cipher_candidate(c)
} else := "below CNSA 2.0 parameters" if {
	is_cnsa_hash_candidate(c)
} else := base_reason(c, "quantum-vulnerable")

cnsa_reason(_, "na") := "KDF or DRBG primitive: outside CNSA 2.0 cipher, hash and public-key tables"

cnsa_reason(c, "unknown") := "Algorithm chosen at runtime; inspect the occurrence" if {
	is_unresolved(c)
} else := "Not identified in the CNSA 2.0 algorithm suite; review it"

# Deadlines (year or null).
deadline(c, result) := null if {
	active_profile == "default"
} else := nist_8547_deadline(c, result) if {
	active_profile == "nist-ir-8547"
} else := cnsa_deadline(c, result) if {
	active_profile == "cnsa-2.0"
}

nist_8547_deadline(_, "quantum-vulnerable") := nist_8547_deprecation_year

nist_8547_deadline(_, result) := null if result != "quantum-vulnerable"

cnsa_deadline(c, "quantum-vulnerable") := cnsa_symmetric_deadline if {
	is_cnsa_cipher_candidate(c)
} else := cnsa_symmetric_deadline if {
	is_cnsa_hash_candidate(c)
} else := cnsa_pk_deadline

cnsa_deadline(_, result) := null if result != "quantum-vulnerable"

# Requirement text for every verdict and profile.
requirement(_, "weak") := "NIST SP 800-131A Rev. 2: disallowed (classically weak)"

requirement(_, "unknown") := "Manual review required"

requirement(_, "quantum-vulnerable") := "NIST FIPS 203/204/205: migrate to post-quantum public-key cryptography" if {
	active_profile == "default"
}

requirement(_, "quantum-safe") := "Meets NIST post-quantum criteria" if {
	active_profile == "default"
}

requirement(_, "na") := "Outside public-key policy" if {
	active_profile == "default"
}

requirement(c, "quantum-vulnerable") := "NIST IR 8547 (Final, Oct 2026) / SP 800-131A: 112-bit symmetric/hash security deprecated after 2030" if {
	active_profile == "nist-ir-8547"
	is_112_bit_symmetric(c)
} else := "NIST IR 8547 (Final, Oct 2026): 112-bit public-key security deprecated after 2030, disallowed after 2035" if {
	active_profile == "nist-ir-8547"
	is_112_bit_public_key(c)
} else := "NIST IR 8547 (Final, Oct 2026): quantum-vulnerable public-key cryptography deprecated after 2030, disallowed after 2035" if {
	active_profile == "nist-ir-8547"
}

requirement(c, "quantum-safe") := "NIST IR 8547 (Final, Oct 2026): approved symmetric/hash algorithm (>=128-bit classical security)" if {
	active_profile == "nist-ir-8547"
	is_approved_symmetric_128_plus(c)
} else := "NIST IR 8547 (Final, Oct 2026): approved post-quantum or hybrid algorithm" if {
	active_profile == "nist-ir-8547"
}

requirement(_, "na") := "NIST IR 8547 (Final, Oct 2026): outside public-key and symmetric transition thresholds" if {
	active_profile == "nist-ir-8547"
}

requirement(c, "quantum-vulnerable") := "CNSA 2.0 requires AES-256 (U/OO/194427-22, Sept 2022)" if {
	active_profile == "cnsa-2.0"
	is_cnsa_cipher_candidate(c)
} else := "CNSA 2.0 requires SHA-384 or SHA-512 (U/OO/194427-22, Sept 2022)" if {
	active_profile == "cnsa-2.0"
	is_cnsa_hash_candidate(c)
} else := "CNSA 2.0 requires ML-KEM-1024 (U/OO/194427-22, Sept 2022)" if {
	active_profile == "cnsa-2.0"
	base_classification(c) == "quantum-safe"
	primitive_allows(c, hybrid_kem_primitives)
} else := "CNSA 2.0 requires ML-DSA-87 or LMS/XMSS (U/OO/194427-22, Sept 2022)" if {
	active_profile == "cnsa-2.0"
	base_classification(c) == "quantum-safe"
} else := concat("", [
	"CNSA 2.0 (",
	cnsa_category_labels[active_cnsa_category],
	"): exclusive use of ML-KEM-1024 / ML-DSA-87 by ",
	year_text[cnsa_pk_deadline],
	" (U/OO/194427-22, Sept 2022)",
]) if {
	active_profile == "cnsa-2.0"
}

requirement(_, "quantum-safe") := "Meets NSA CNSA 2.0 parameters (U/OO/194427-22, Sept 2022)" if {
	active_profile == "cnsa-2.0"
}

requirement(_, "na") := "Outside NSA CNSA 2.0 cipher, hash and public-key tables" if {
	active_profile == "cnsa-2.0"
}

known_results := {"weak", "quantum-vulnerable", "quantum-safe", "na", "unknown"}

# Results the policy rejects: broken today, then quantum-vulnerable.
denied_results := {"weak", "quantum-vulnerable"}

# The rule behind an algorithm's verdict.
algorithm_rule(result) := "classical_weakness" if {
	result == "weak"
} else := "nist_ir_8547" if {
	active_profile == "nist-ir-8547"
} else := "cnsa_2_0" if {
	active_profile == "cnsa-2.0"
} else := "asymmetric_quantum_safe"

reason(_, result) := "Result of the quantum-safety classification" if not result in known_results

# Verdict, reason, deadline and requirement for one algorithm component.
verdict(c) := {
	"result": result,
	"reason": reason(c, result),
	"deadline": deadline(c, result),
	"requirement": requirement(c, result),
} if result := classification(c)

quantum_safe.findings contains finding if {
	some c in input.components
	c.cryptoProperties.assetType == "algorithm"
	result := classification(c)
	finding := {"bom-ref": c["bom-ref"], "result": result, "rule": algorithm_rule(result)}
}

# The bom-ref is optional in CycloneDX. Verdicts carry the component's index
# in `components` so hosts can match components without one.
bom_ref(c) := ref if ref := c["bom-ref"]

else := null

# Pairs of algorithm bom-ref and result. A set, so duplicate bom-refs from other
# tools cannot cause a conflict.
algorithm_results contains [c["bom-ref"], classification(c)] if {
	some c in input.components
	c.cryptoProperties.assetType == "algorithm"
}

# Deadlines per algorithm bom-ref for quantum-vulnerable results, indexed as a
# map so linked material/certificate lookups stay O(1) in Wasm.
algorithm_deadlines[ref] contains d if {
	some c in input.components
	c.cryptoProperties.assetType == "algorithm"
	ref := c["bom-ref"]
	v := verdict(c)
	v.result == "quantum-vulnerable"
	is_number(v.deadline)
	d := v.deadline
}

linked_deadlines(refs) := {d | some r in refs; some d in algorithm_deadlines[r]}

linked_deadline(refs) := min(linked_deadlines(refs)) if {
	count(linked_deadlines(refs)) > 0
} else := null

# The algorithm of each related material, indexed by the material's bom-ref, so a
# certificate can follow its subject public key to the key's algorithm.
material_algorithms[ref] contains a if {
	some m in input.components
	m.cryptoProperties.assetType == "related-crypto-material"
	ref := m["bom-ref"]
	a := m.cryptoProperties.relatedCryptoMaterialProperties.algorithmRef
}

# A certificate's algorithms: its signature algorithm, the algorithm of its subject
# public key, and algorithms named in `relatedCryptographicAssets` (CycloneDX 1.7).
certificate_algorithms(c) := (signature | key) | related if {
	props := c.cryptoProperties.certificateProperties
	signature := {r | r := props.signatureAlgorithmRef}
	key := {a | some a in material_algorithms[props.subjectPublicKeyRef]}
	related := {x.ref | some x in props.relatedCryptographicAssets; x.type == "algorithm"}
}

# Algorithms a material or certificate refers to, when the BOM records any.
linked_algorithms(c) := {ref} if {
	c.cryptoProperties.assetType == "related-crypto-material"
	ref := c.cryptoProperties.relatedCryptoMaterialProperties.algorithmRef
} else := refs if {
	c.cryptoProperties.assetType == "certificate"
	refs := certificate_algorithms(c)
	count(refs) > 0
}

# A material or certificate inherits the verdict of its algorithms. The worst
# result wins, also when several algorithms share a bom-ref: a certificate signed
# with SHA-1, or whose key is RSA-1024, is weak.
#
# Look the pairs up as `algorithm_results[[ref, result]]`, not with `in`: the
# Wasm build compiles `in` on a set to a linear scan, which made a
# 3,000-component BOM take 0.9 s per entrypoint instead of 0.12 s.
linked_verdict(refs) := {
	"result": "weak",
	"reason": "Linked to an algorithm that is broken today (classically weak)",
	"deadline": null,
	"requirement": "NIST SP 800-131A Rev. 2: replace material with its broken algorithm",
} if {
	some ref in refs
	algorithm_results[[ref, "weak"]]
} else := {
	"result": "quantum-vulnerable",
	"reason": "Linked to a quantum-vulnerable algorithm",
	"deadline": linked_deadline(refs),
	"requirement": linked_qv_requirement(linked_deadline(refs)),
} if {
	some ref in refs
	algorithm_results[[ref, "quantum-vulnerable"]]
} else := {
	"result": "unknown",
	"reason": "Linked to an algorithm the policy cannot classify; review it",
	"deadline": null,
	"requirement": "Manual review required",
} if {
	some ref in refs
	algorithm_results[[ref, "unknown"]]
} else := {
	"result": "quantum-safe",
	"reason": "Linked to an algorithm that meets the profile",
	"deadline": null,
	"requirement": linked_safe_requirement,
} if {
	some ref in refs
	algorithm_results[[ref, "quantum-safe"]]
} else := {
	"result": "na",
	"reason": "Linked to a symmetric or hash primitive: outside this public-key policy",
	"deadline": null,
	"requirement": "Outside public-key policy",
} if {
	some ref in refs
	algorithm_results[[ref, "na"]]
} else := {
	"result": "unknown",
	"reason": "The linked algorithm is not in this BOM; review it",
	"deadline": null,
	"requirement": "Manual review required",
}

linked_qv_requirement(d) := concat("", [
	"NIST IR 8547 (Final, Oct 2026): replace linked material by ",
	year_text[d],
	" (disallowed after 2035)",
]) if {
	active_profile == "nist-ir-8547"
	year_text[d]
} else := concat("", [
	"CNSA 2.0 (",
	cnsa_category_labels[active_cnsa_category],
	"): replace linked material by ",
	year_text[d],
	" (U/OO/194427-22, Sept 2022)",
]) if {
	active_profile == "cnsa-2.0"
	year_text[d]
} else := "Replace linked material together with its quantum-vulnerable algorithm"

linked_safe_requirement := "Meets NSA CNSA 2.0 parameters (U/OO/194427-22, Sept 2022)" if {
	active_profile == "cnsa-2.0"
} else := "NIST IR 8547 (Final, Oct 2026): linked to an approved algorithm" if {
	active_profile == "nist-ir-8547"
} else := "Meets NIST post-quantum criteria"

linked_asset_types := {"related-crypto-material", "certificate"}

quantum_safe.verdicts contains entry if {
	some i, c in input.components
	c.cryptoProperties.assetType == "algorithm"
	v := verdict(c)
	entry := {
		"index": i,
		"bom-ref": bom_ref(c),
		"rule": algorithm_rule(v.result),
		"result": v.result,
		"reason": v.reason,
		"deadline": v.deadline,
		"requirement": v.requirement,
	}
}

quantum_safe.verdicts contains entry if {
	some i, c in input.components
	c.cryptoProperties.assetType in linked_asset_types
	v := linked_verdict(linked_algorithms(c))
	entry := {
		"index": i,
		"bom-ref": bom_ref(c),
		"rule": "linked_algorithm",
		"result": v.result,
		"reason": v.reason,
		"deadline": v.deadline,
		"requirement": v.requirement,
	}
}

quantum_safe.verdicts contains entry if {
	some i, c in input.components
	c.cryptoProperties.assetType in linked_asset_types
	not linked_algorithms(c)
	entry := {
		"index": i,
		"bom-ref": bom_ref(c),
		"rule": "linked_algorithm",
		"result": "unknown",
		"reason": "No linked algorithm in the BOM; review it",
		"deadline": null,
		"requirement": "Manual review required",
	}
}

# ---------------------------------------------------------------------------
# Protocols
# ---------------------------------------------------------------------------

# Name parts of cipher suites and OpenSSL cipher-string keywords that are broken
# today: RC4, DES and triple DES, IDEA and RC2, no encryption or authentication
# (NULL, eNULL, aNULL), export and low grade (EXPORT, EXP, LOW), SSL 2.0, anonymous
# key exchange and MD5.
weak_suite_markers := {
	"RC4", "DES", "IDEA", "RC2", "NULL", "EXPORT", "EXP", "LOW", "SSLV2",
	"ANON", "ADH", "AECDH", "MD5",
}

is_weak_suite(name) if {
	some marker in weak_suite_markers
	contains(upper(name), marker)
}

# Enabled cipher-suite names, and the enabled entries of the cipher string the
# component records as written in its `gerion:cbom:cipher-string` property
# (`HIGH:LOW:!aNULL`). Exclusions (`!x`, `-x`) enable nothing and are skipped; `+x`
# moves `x` and keeps it; a cut string ends with `…`.
cipher_entries(c) := suites | keywords if {
	suites := {s.name | some s in c.cryptoProperties.protocolProperties.cipherSuites}
	keywords := {trim_left(trim_right(k, "…"), "+") |
		some p in c.properties
		p.name == "gerion:cbom:cipher-string"
		some k in split(p.value, ":")
		not startswith(k, "!")
		not startswith(k, "-")
	}
}

weak_suites(c) := {name | some name in cipher_entries(c); is_weak_suite(name)}

# SSL 2.0 and 3.0, TLS 1.0 and TLS 1.1 (RFC 7568, RFC 8996). `SSLv2Hello` counts: it
# enables the SSL 2.0-compatible hello, which only legacy peers need. DTLS 1.0 is
# deprecated with TLS 1.1 (RFC 8996); its type is `other` in CycloneDX 1.6, so its name
# decides.
is_weak_protocol_version(c) if startswith(upper(c.name), "SSLV")

is_weak_protocol_version(c) if upper(c.name) == "DTLSV1.0"

is_weak_protocol_version(c) if {
	c.cryptoProperties.protocolProperties.type == "tls"
	c.cryptoProperties.protocolProperties.version in {"1", "1.0", "1.1"}
}

protocol_verdict(c) := {
	"result": "weak",
	"reason": "SSL, TLS 1.0, TLS 1.1 and DTLS 1.0 are deprecated (RFC 7568, RFC 8996) and broken today",
	"deadline": null,
	"requirement": "NIST SP 800-52 Rev. 2: TLS 1.2 or later",
} if {
	is_weak_protocol_version(c)
} else := {
	"result": "weak",
	"reason": concat("", ["Weak cipher suites enabled: ", concat(", ", sort(weak_suites(c)))]),
	"deadline": null,
	"requirement": "NIST SP 800-52 Rev. 2: approved cipher suites only",
} if {
	count(weak_suites(c)) > 0
}

# Weak protocols only: other protocols get no verdict, as before.
quantum_safe.verdicts contains entry if {
	some i, c in input.components
	c.cryptoProperties.assetType == "protocol"
	v := protocol_verdict(c)
	entry := {
		"index": i,
		"bom-ref": bom_ref(c),
		"rule": "tls_protocol",
		"result": v.result,
		"reason": v.reason,
		"deadline": v.deadline,
		"requirement": v.requirement,
	}
}

# Optional `--fail-before <year>` gate: when `input.fail_before` is set, only
# verdicts whose deadline is at or before that year are denied. `weak`
# verdicts are broken today and always denied.
has_fail_before if is_number(input.fail_before)

is_denied(v) if {
	v.result in denied_results
	not has_fail_before
}

is_denied(v) if {
	v.result == "weak"
	has_fail_before
}

is_denied(v) if {
	v.result in denied_results
	has_fail_before
	is_number(v.deadline)
	v.deadline <= input.fail_before
}

# Assets the policy rejects, weak or quantum-vulnerable (or those due by
# `input.fail_before`): `gerion-cbom check` exits with code 4 when non-empty.
quantum_safe.deny contains entry if {
	some v in quantum_safe.verdicts
	is_denied(v)
	entry := {"index": v.index, "bom-ref": v["bom-ref"], "rule": v.rule, "reason": v.reason}
}
