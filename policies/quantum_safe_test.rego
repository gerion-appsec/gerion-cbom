# SPDX-FileCopyrightText: 2026 Elihú Salcedo
# SPDX-License-Identifier: AGPL-3.0-or-later

package policies_test

import data.policies
import rego.v1

test_classification if {
	cases := [
		["ML-KEM-768", "kem", "2.16.840.1.101.3.4.4.2", "quantum-safe"],
		["ML-DSA-44", "signature", "2.16.840.1.101.3.4.3.17", "quantum-safe"],
		["ECDH", "key-agree", "", "quantum-vulnerable"],
		["SHA256withRSA", "signature", "1.2.840.113549.1.1.11", "quantum-vulnerable"],
		["SHA256withECDSA", "signature", "1.2.840.10045.4.3.2", "quantum-vulnerable"],
		["RSA-OAEP", "pke", "1.2.840.113549.1.1.7", "quantum-vulnerable"],
		["mismatched", "signature", "2.16.840.1.101.3.4.4.2", "unknown"],
		["Kyber", "kem", "", "unknown"],
		["custom", "key-agree", "", "unknown"],
		["AES", "ae", "", "na"],
		["RSA-2048", "pke", "1.2.840.113549.1.1.1", "quantum-vulnerable"],
		["x25519-key-agreement", "key-agree", "1.3.101.110", "quantum-vulnerable"],
		["SHA3-256", "hash", "2.16.840.1.101.3.4.2.8", "na"],
		# The JCA names of X25519/X448 and ECMQV key agreement are classical.
		["XDH", "key-agree", "", "quantum-vulnerable"],
		["ECMQV", "key-agree", "1.3.132.1.15", "quantum-vulnerable"],
		# Every ML-KEM and ML-DSA parameter set is quantum-safe, so the family name is too.
		["ML-KEM", "kem", "", "quantum-safe"],
		["ML-DSA", "signature", "", "quantum-safe"],
		# The JDK spells the stateful hash-based signature with a slash.
		["HSS/LMS", "signature", "", "quantum-safe"],
	]
	every row in cases {
		c := {
			"type": "cryptographic-asset", "bom-ref": "x", "name": row[0],
			"cryptoProperties": {"assetType": "algorithm", "oid": row[2], "algorithmProperties": {"primitive": row[1]}},
		}
		actual := policies.quantum_safe.findings with input as {"components": [c, {"type": "library"}]}
		actual == {{"bom-ref": "x", "result": row[3], "rule": "asymmetric_quantum_safe"}}
	}
}

test_merged_cbom_fixture if {
	merged_bom := {
		"metadata": {"component": {"type": "application", "bom-ref": "app:demo", "name": "demo"}},
		"components": [
			{
				"type": "library",
				"bom-ref": "pkg:pypi/cryptography",
				"name": "pyca/cryptography",
				"purl": "pkg:pypi/cryptography",
				"evidence": {"occurrences": [{"location": "a.py", "line": 1}, {"location": "b.py", "line": 1}]},
			},
			{
				"type": "cryptographic-asset",
				"bom-ref": "crypto/algorithm/rsa@1.2.840.113549.1.1.1",
				"name": "RSA",
				"cryptoProperties": {
					"assetType": "algorithm",
					"oid": "1.2.840.113549.1.1.1",
					"algorithmProperties": {"primitive": "pke"},
				},
				"evidence": {"occurrences": [{"location": "a.py", "line": 4}, {"location": "b.py", "line": 8}]},
			},
			{
				"type": "cryptographic-asset",
				"bom-ref": "crypto/algorithm/sha256@2.16.840.1.101.3.4.2.1",
				"name": "SHA256",
				"cryptoProperties": {
					"assetType": "algorithm",
					"oid": "2.16.840.1.101.3.4.2.1",
					"algorithmProperties": {"primitive": "hash"},
				},
				"evidence": {"occurrences": [{"location": "a.py", "line": 10}, {"location": "b.py", "line": 12}]},
			},
			{
				"type": "cryptographic-asset",
				"bom-ref": "crypto/private-key/rsa-2048",
				"name": "RSA-2048",
				"cryptoProperties": {
					"assetType": "related-crypto-material",
					"relatedCryptoMaterialProperties": {
						"type": "private-key",
						"size": 2048,
						"algorithmRef": "crypto/algorithm/rsa@1.2.840.113549.1.1.1",
					},
				},
			},
		],
		"dependencies": [
			{"ref": "app:demo", "dependsOn": ["crypto/algorithm/rsa@1.2.840.113549.1.1.1", "crypto/algorithm/sha256@2.16.840.1.101.3.4.2.1", "crypto/private-key/rsa-2048", "pkg:pypi/cryptography"]},
			{"ref": "crypto/private-key/rsa-2048", "dependsOn": ["crypto/algorithm/rsa@1.2.840.113549.1.1.1"]},
			{"ref": "pkg:pypi/cryptography", "provides": ["crypto/algorithm/rsa@1.2.840.113549.1.1.1"]},
		],
	}
	actual := policies.quantum_safe.findings with input as merged_bom
	actual == {
		{"bom-ref": "crypto/algorithm/rsa@1.2.840.113549.1.1.1", "result": "quantum-vulnerable", "rule": "asymmetric_quantum_safe"},
		{"bom-ref": "crypto/algorithm/sha256@2.16.840.1.101.3.4.2.1", "result": "na", "rule": "asymmetric_quantum_safe"},
	}
}

test_security_level_precedes_name_and_oid if {
	every row in [["RSA", 3, "quantum-safe"], ["ML-KEM-768", 0, "quantum-vulnerable"]] {
		c := {"name": row[0], "cryptoProperties": {"oid": "2.16.840.1.101.3.4.4.2", "algorithmProperties": {"primitive": "kem", "nistQuantumSecurityLevel": row[1]}}}
		policies.classification(c) == row[2]
	}
}

algorithm(ref, name, primitive, oid) := {
	"type": "cryptographic-asset", "bom-ref": ref, "name": name,
	"cryptoProperties": {"assetType": "algorithm", "oid": oid, "algorithmProperties": {"primitive": primitive}},
}

material(ref, algorithm_ref) := {
	"type": "cryptographic-asset", "bom-ref": ref, "name": ref,
	"cryptoProperties": {
		"assetType": "related-crypto-material",
		"relatedCryptoMaterialProperties": {"type": "private-key", "algorithmRef": algorithm_ref},
	},
}

test_verdicts_cover_algorithms_and_linked_material if {
	bom := {"components": [
		algorithm("rsa", "RSA", "pke", "1.2.840.113549.1.1.1"),
		algorithm("kem", "ML-KEM-768", "kem", "2.16.840.1.101.3.4.4.2"),
		material("rsa-key", "rsa"),
		material("kem-key", "kem"),
		material("lost-key", "missing"),
		{"type": "library", "bom-ref": "pkg:pypi/cryptography", "name": "cryptography"},
	]}
	verdicts := policies.quantum_safe.verdicts with input as bom
	results := {[v.index, v["bom-ref"], v.rule, v.result] | some v in verdicts}
	results == {
		[0, "rsa", "asymmetric_quantum_safe", "quantum-vulnerable"],
		[1, "kem", "asymmetric_quantum_safe", "quantum-safe"],
		[2, "rsa-key", "linked_algorithm", "quantum-vulnerable"],
		[3, "kem-key", "linked_algorithm", "quantum-safe"],
		[4, "lost-key", "linked_algorithm", "unknown"],
	}
	every v in verdicts {
		v.reason != ""
	}
}

test_deny_lists_only_quantum_vulnerable_assets if {
	bom := {"components": [
		algorithm("rsa", "RSA", "pke", ""),
		algorithm("aes", "AES", "ae", ""),
		algorithm("kyber", "Kyber", "kem", ""),
		material("rsa-key", "rsa"),
	]}
	denied := policies.quantum_safe.deny with input as bom
	{[d.index, d["bom-ref"]] | some d in denied} == {[0, "rsa"], [3, "rsa-key"]}
}

test_verdicts_tolerate_other_tools if {
	# No bom-ref, duplicate bom-refs with different results, a material without
	# algorithmRef and a certificate linked by signatureAlgorithmRef.
	no_ref := {"type": "cryptographic-asset", "name": "ECDSA", "cryptoProperties": {"assetType": "algorithm"}}
	certificate := {
		"type": "cryptographic-asset", "bom-ref": "cert", "name": "cert",
		"cryptoProperties": {"assetType": "certificate", "certificateProperties": {"signatureAlgorithmRef": "dup"}},
	}
	bare_key := {"type": "cryptographic-asset", "bom-ref": "bare", "name": "key", "cryptoProperties": {"assetType": "related-crypto-material"}}
	bom := {"components": [
		no_ref,
		algorithm("dup", "AES", "ae", ""),
		algorithm("dup", "RSA", "pke", ""),
		certificate,
		bare_key,
	]}
	verdicts := policies.quantum_safe.verdicts with input as bom
	{[v.index, v["bom-ref"], v.result] | some v in verdicts} == {
		[0, null, "quantum-vulnerable"],
		[1, "dup", "na"],
		[2, "dup", "quantum-vulnerable"],
		[3, "cert", "quantum-vulnerable"],
		[4, "bare", "unknown"],
	}
}

leveled(ref, name, primitive, level) := {
	"type": "cryptographic-asset", "bom-ref": ref, "name": name,
	"cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": primitive, "nistQuantumSecurityLevel": level}},
}

test_nist_quantum_security_level_comes_first if {
	bom := {"components": [
		leveled("rsa", "RSA-PKCS1-1.5-SHA-256", "signature", 0),
		leveled("kem", "custom-kem", "kem", 3),
		leveled("aes", "AES-128-GCM", "ae", 1),
		leveled("x", "Kyber", "kem", null),
	]}
	verdicts := policies.quantum_safe.verdicts with input as bom
	{[v.index, v.result, v.reason] | some v in verdicts} == {
		[0, "quantum-vulnerable", "NIST quantum security level 0: Shor's algorithm breaks classical public-key cryptography"],
		[1, "quantum-safe", "NIST post-quantum algorithm by its NIST quantum security level"],
		[2, "na", "Symmetric or hash primitive: outside this public-key policy"],
		[3, "unknown", "Not identified as a NIST post-quantum or a classical public-key algorithm; review it"],
	}
}

weak_case(name, primitive, oid, extra) := {
	"type": "cryptographic-asset", "bom-ref": "x", "name": name,
	"cryptoProperties": {"assetType": "algorithm", "oid": oid, "algorithmProperties": object.union({"primitive": primitive}, extra)},
}

test_classical_weakness_comes_first if {
	cases := [
		# Hashes, by name, OID or family.
		["MD5", "hash", "1.2.840.113549.2.5", {}],
		["MD4", "hash", "", {}],
		["md2", "hash", "", {}],
		["x", "hash", "1.2.840.113549.2.5", {}],
		["SHA-1", "hash", "1.3.14.3.2.26", {"classicalSecurityLevel": 0}],
		["SHA1", "hash", "", {}],
		["y", "hash", "", {"algorithmFamily": "SHA-1"}],
		# Signatures over SHA-1 or MD5, ahead of the quantum rules.
		["RSA-PKCS1-1.5-SHA-1", "signature", "1.2.840.113549.1.1.5", {"nistQuantumSecurityLevel": 0}],
		["SHA1withDSA", "signature", "1.2.840.10040.4.3", {}],
		["MD5withRSA", "signature", "", {}],
		["ECDSA-SHA1", "signature", "", {}],
		# Ciphers.
		["DES", "block-cipher", "", {}],
		["DESede/CBC/PKCS5Padding", "block-cipher", "", {}],
		["3DES-CBC", "block-cipher", "", {}],
		["TDEA", "block-cipher", "", {}],
		["z", "block-cipher", "1.2.840.113549.3.7", {}],
		["RC2", "block-cipher", "", {}],
		["RC4", "stream-cipher", "", {}],
		["ARCFOUR", "stream-cipher", "", {}],
		["Blowfish-CBC", "block-cipher", "", {}],
		# Short keys and small curves.
		["RSA-1024", "pke", "1.2.840.113549.1.1.1", {}],
		["RSA", "pke", "1.2.840.113549.1.1.1", {"parameterSetIdentifier": "1024"}],
		["DSA-1024", "signature", "", {}],
		["DH", "key-agree", "", {"algorithmFamily": "FFDH", "parameterSetIdentifier": "1536"}],
		["ECDH", "key-agree", "", {"parameterSetIdentifier": "192"}],
		["ECDSA-P-192-SHA-256", "signature", "1.2.840.10045.4.3.2", {}],
		["ECDSA", "signature", "", {"curve": "nist/P-192"}],
		["EC", "pke", "", {"ellipticCurve": "secg/secp160r1"}],
		# Non-cryptographic random.
		["java.util.Random", "other", "", {}],
		["ThreadLocalRandom", "other", "", {}],
		["random.randint", "other", "", {}],
		["random", "other", "", {}],
	]
	every row in cases {
		c := weak_case(row[0], row[1], row[2], row[3])
		policies.classification(c) == "weak"
		policies.quantum_safe.findings with input as {"components": [c]} == {{"bom-ref": "x", "result": "weak", "rule": "classical_weakness"}}
		v := policies.verdict(c)
		v.reason != ""
	}
}

test_strong_algorithms_are_not_weak if {
	cases := [
		["SHA-256", "hash", "2.16.840.1.101.3.4.2.1", {}, "na"],
		["SHA-512", "hash", "2.16.840.1.101.3.4.2.3", {"algorithmFamily": "SHA-2"}, "na"],
		["AES-256-GCM", "ae", "2.16.840.1.101.3.4.1.46", {}, "na"],
		["HMAC-SHA-1", "mac", "1.2.840.113549.2.7", {}, "na"],
		["PBKDF2-SHA-1", "kdf", "1.2.840.113549.1.5.12", {}, "na"],
		["SHA1PRNG", "drbg", "", {}, "na"],
		["random.SystemRandom", "drbg", "", {}, "na"],
		["SecureRandom", "drbg", "", {}, "na"],
		["DESX-unrelated-name", "other", "", {}, "unknown"],
		["ML-KEM-768", "kem", "2.16.840.1.101.3.4.4.2", {}, "quantum-safe"],
		["RSA-2048", "pke", "1.2.840.113549.1.1.1", {"parameterSetIdentifier": "2048"}, "quantum-vulnerable"],
		["RSA-PKCS1-1.5-SHA-256", "signature", "1.2.840.113549.1.1.11", {}, "quantum-vulnerable"],
		["ECDSA-P-256-SHA-256", "signature", "1.2.840.10045.4.3.2", {"curve": "nist/P-256"}, "quantum-vulnerable"],
		["ECDH", "key-agree", "", {"parameterSetIdentifier": "256"}, "quantum-vulnerable"],
	]
	every row in cases {
		policies.classification(weak_case(row[0], row[1], row[2], row[3])) == row[4]
	}
}

test_weak_algorithms_are_denied_and_inherited if {
	bom := {"components": [
		algorithm("md5", "MD5", "hash", "1.2.840.113549.2.5"),
		algorithm("rsa", "RSA-1024", "pke", "1.2.840.113549.1.1.1"),
		material("rsa-key", "rsa"),
		algorithm("aes", "AES", "ae", ""),
	]}
	verdicts := policies.quantum_safe.verdicts with input as bom
	{[v.index, v.rule, v.result] | some v in verdicts} == {
		[0, "classical_weakness", "weak"],
		[1, "classical_weakness", "weak"],
		[2, "linked_algorithm", "weak"],
		[3, "asymmetric_quantum_safe", "na"],
	}
	denied := policies.quantum_safe.deny with input as bom
	{d.index | some d in denied} == {0, 1, 2}
}

test_weak_outranks_other_results_for_shared_refs if {
	bom := {"components": [
		algorithm("dup", "RSA", "pke", ""),
		algorithm("dup", "RSA-1024", "pke", ""),
		material("key", "dup"),
	]}
	verdicts := policies.quantum_safe.verdicts with input as bom
	some v in verdicts
	v.index == 2
	v.result == "weak"
}

test_unresolved_algorithm_is_unknown_with_its_reason if {
	unresolved := {"name": "gerion:cbom:unresolved", "value": "true"}
	cases := [
		["unresolved-hash", "hash"],
		["unresolved-cipher", "unknown"],
		["unresolved-signature", "signature"],
		["unresolved-random", "drbg"],
	]
	every row in cases {
		c := {
			"type": "cryptographic-asset", "bom-ref": "u", "name": row[0],
			"cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": row[1], "nistQuantumSecurityLevel": 1}},
			"properties": [unresolved],
		}
		bom := {"components": [c]}
		policies.quantum_safe.findings == {{"bom-ref": "u", "result": "unknown", "rule": "asymmetric_quantum_safe"}} with input as bom
		policies.quantum_safe.verdicts == {{
			"index": 0, "bom-ref": "u", "rule": "asymmetric_quantum_safe", "result": "unknown",
			"reason": "Algorithm chosen at runtime; inspect the occurrence",
			"deadline": null, "requirement": "Manual review required",
		}} with input as bom
		count(policies.quantum_safe.deny) == 0 with input as bom
	}
}

test_unresolved_property_must_be_true if {
	c := {
		"type": "cryptographic-asset", "bom-ref": "h", "name": "SHA-256",
		"cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "hash"}},
		"properties": [{"name": "gerion:cbom:unresolved", "value": "false"}],
	}
	policies.quantum_safe.findings == {{"bom-ref": "h", "result": "na", "rule": "asymmetric_quantum_safe"}} with input as {"components": [c]}
}

test_default_profile_adds_null_deadline_and_requirement if {
	bom := {"components": [
		algorithm("rsa", "RSA-2048", "pke", "1.2.840.113549.1.1.1"),
		algorithm("aes", "AES-128-GCM", "ae", "2.16.840.1.101.3.4.1.6"),
		algorithm("kem", "ML-KEM-768", "kem", "2.16.840.1.101.3.4.4.2"),
		algorithm("md5", "MD5", "hash", "1.2.840.113549.2.5"),
		material("rsa-key", "rsa"),
	]}
	verdicts := policies.quantum_safe.verdicts with input as bom
	every v in verdicts {
		v.deadline == null
		v.requirement != ""
	}

	# Explicit profile "default" produces the exact same verdicts.
	explicit := policies.quantum_safe.verdicts with input as object.union(bom, {"profile": "default"})
	explicit == verdicts
}

test_hybrid_kems_and_composite_signatures_default_and_nist if {
	hybrid_cases := [
		["X25519MLKEM768", "key-agree", ""],
		["SecP256r1MLKEM768", "key-agree", ""],
		["SecP384r1MLKEM1024", "key-agree", ""],
		["X25519-ML-KEM-768", "kem", ""],
		["id-MLKEM768-X25519-SHA3-256", "kem", "1.3.6.1.5.5.7.6.58"],
		["id-MLKEM768-ECDH-P256-SHA3-256", "kem", "1.3.6.1.5.5.7.6.59"],
		["id-MLKEM1024-ECDH-P384-SHA3-256", "kem", "1.3.6.1.5.5.7.6.63"],
		["id-MLDSA44-RSA2048-PSS-SHA256", "signature", "1.3.6.1.5.5.7.6.37"],
		["MLDSA65-ECDSA-P384-SHA512", "signature", "1.3.6.1.5.5.7.6.46"],
		["id-MLDSA87-ECDSA-P384-SHA512", "signature", "1.3.6.1.5.5.7.6.49"],
		["COMPSIG-MLDSA87-Ed448-SHAKE256", "signature", "1.3.6.1.5.5.7.6.51"],
		["LMS", "signature", "1.2.840.113549.1.9.16.3.17"],
		["XMSS", "signature", "1.3.6.1.5.5.7.6.34"],
		["XMSS-MT", "signature", "1.3.6.1.5.5.7.6.35"],
	]
	every row in hybrid_cases {
		c := algorithm("h", row[0], row[1], row[2])
		every profile in {"default", "nist-ir-8547"} {
			verdicts := policies.quantum_safe.verdicts with input as {"components": [c], "profile": profile}
			count(verdicts) == 1
			some v in verdicts
			v.result == "quantum-safe"
			v.deadline == null
			count(policies.quantum_safe.deny) == 0 with input as {"components": [c], "profile": profile}
		}
	}

	# Obsoleted pre-standard Kyber hybrid drafts are not accepted as quantum-safe.
	draft := algorithm("d", "X25519Kyber768Draft00", "key-agree", "")
	policies.classification(draft) == "unknown"
}

test_nist_ir_8547_profile_thresholds if {
	bom := {
		"profile": "nist-ir-8547",
		"components": [
			weak_case("RSA-2048", "pke", "1.2.840.113549.1.1.1", {"parameterSetIdentifier": "2048", "classicalSecurityLevel": 112, "nistQuantumSecurityLevel": 0}),
			weak_case("ECDSA-P-256-SHA-256", "signature", "1.2.840.10045.4.3.2", {"curve": "nist/P-256", "classicalSecurityLevel": 128, "nistQuantumSecurityLevel": 0}),
			weak_case("RSA-3072", "pke", "1.2.840.113549.1.1.1", {"parameterSetIdentifier": "3072", "classicalSecurityLevel": 128, "nistQuantumSecurityLevel": 0}),
			weak_case("AES-128-GCM", "ae", "2.16.840.1.101.3.4.1.6", {"parameterSetIdentifier": "128", "classicalSecurityLevel": 128, "nistQuantumSecurityLevel": 1}),
			weak_case("SHA-224", "hash", "2.16.840.1.101.3.4.2.4", {"parameterSetIdentifier": "224"}),
			weak_case("SHA-256", "hash", "2.16.840.1.101.3.4.2.1", {"parameterSetIdentifier": "256"}),
			weak_case("MD5", "hash", "1.2.840.113549.2.5", {}),
			weak_case("ML-KEM-768", "kem", "2.16.840.1.101.3.4.4.2", {"nistQuantumSecurityLevel": 3}),
			weak_case("SecureRandom", "drbg", "", {}),
			material("rsa-key", "x"),
		],
	}

	# Give each component a distinct bom-ref for clean verification.
	bom_refs := [
		object.union(bom.components[0], {"bom-ref": "rsa-2048"}),
		object.union(bom.components[1], {"bom-ref": "ecdsa-p256"}),
		object.union(bom.components[2], {"bom-ref": "rsa-3072"}),
		object.union(bom.components[3], {"bom-ref": "aes-128"}),
		object.union(bom.components[4], {"bom-ref": "sha-224"}),
		object.union(bom.components[5], {"bom-ref": "sha-256"}),
		object.union(bom.components[6], {"bom-ref": "md5"}),
		object.union(bom.components[7], {"bom-ref": "ml-kem-768"}),
		object.union(bom.components[8], {"bom-ref": "drbg"}),
		material("rsa-key", "rsa-2048"),
	]
	verdicts := policies.quantum_safe.verdicts with input as {"profile": "nist-ir-8547", "components": bom_refs}
	summary := {[v["bom-ref"], v.result, v.deadline, v.rule] | some v in verdicts}

	# NIST IR 8547 (Final, Oct 2026) removed the 112-bit exemption: all approved
	# quantum-vulnerable public-key algorithms are deprecated after 2030 (and
	# disallowed after 2035), as are 112-bit symmetric/hash parameters.
	summary == {
		["rsa-2048", "quantum-vulnerable", 2030, "nist_ir_8547"],
		["ecdsa-p256", "quantum-vulnerable", 2030, "nist_ir_8547"],
		["rsa-3072", "quantum-vulnerable", 2030, "nist_ir_8547"],
		["aes-128", "quantum-safe", null, "nist_ir_8547"],
		["sha-224", "quantum-vulnerable", 2030, "nist_ir_8547"],
		["sha-256", "quantum-safe", null, "nist_ir_8547"],
		["md5", "weak", null, "classical_weakness"],
		["ml-kem-768", "quantum-safe", null, "nist_ir_8547"],
		["drbg", "na", null, "nist_ir_8547"],
		["rsa-key", "quantum-vulnerable", 2030, "linked_algorithm"],
	}

	# 112-bit public-key requirement notes 112-bit security specifically.
	some v_rsa in verdicts
	v_rsa["bom-ref"] == "rsa-2048"
	contains(v_rsa.requirement, "112-bit")
	contains(v_rsa.requirement, "2030")
}

test_cnsa_2_0_profile_parameters_and_hybrids if {
	components := [
		algorithm("ml-kem-1024", "ML-KEM-1024", "kem", "2.16.840.1.101.3.4.4.3"),
		algorithm("ml-kem-768", "ML-KEM-768", "kem", "2.16.840.1.101.3.4.4.2"),
		algorithm("ml-dsa-87", "ML-DSA-87", "signature", "2.16.840.1.101.3.4.3.19"),
		algorithm("ml-dsa-65", "ML-DSA-65", "signature", "2.16.840.1.101.3.4.3.18"),
		algorithm("lms", "LMS", "signature", "1.2.840.113549.1.9.16.3.17"),
		algorithm("xmss", "XMSS", "signature", "1.3.6.1.5.5.7.6.34"),
		algorithm("aes-256", "AES-256-GCM", "ae", "2.16.840.1.101.3.4.1.46"),
		algorithm("aes-128", "AES-128-GCM", "ae", "2.16.840.1.101.3.4.1.6"),
		algorithm("sha-384", "SHA-384", "hash", "2.16.840.1.101.3.4.2.2"),
		algorithm("sha-512", "SHA-512", "hash", "2.16.840.1.101.3.4.2.3"),
		algorithm("sha-256", "SHA-256", "hash", "2.16.840.1.101.3.4.2.1"),
		algorithm("sha-512-256", "SHA-512/256", "hash", "2.16.840.1.101.3.4.2.6"),
		algorithm("rsa-2048", "RSA-2048", "pke", "1.2.840.113549.1.1.1"),
		algorithm("hyb-cnsa-kem", "SecP384r1MLKEM1024", "key-agree", ""),
		algorithm("hyb-non-cnsa-kem", "X25519MLKEM768", "key-agree", ""),
		algorithm("hyb-cnsa-sig", "id-MLDSA87-ECDSA-P384-SHA512", "signature", "1.3.6.1.5.5.7.6.49"),
		algorithm("hyb-bp-sig", "id-MLDSA87-ECDSA-brainpoolP384r1-SHA512", "signature", "1.3.6.1.5.5.7.6.50"),
		algorithm("hyb-65-sig", "id-MLDSA65-ECDSA-P384-SHA512", "signature", "1.3.6.1.5.5.7.6.46"),
	]

	# Default CNSA category: web-browsers-servers-and-cloud-services (PK 2033, symmetric 2030).
	verdicts := policies.quantum_safe.verdicts with input as {"profile": "cnsa-2.0", "components": components}
	summary := {[v["bom-ref"], v.result, v.deadline] | some v in verdicts}
	summary == {
		["ml-kem-1024", "quantum-safe", null],
		["ml-kem-768", "quantum-vulnerable", 2033],
		["ml-dsa-87", "quantum-safe", null],
		["ml-dsa-65", "quantum-vulnerable", 2033],
		["lms", "quantum-safe", null],
		["xmss", "quantum-safe", null],
		["aes-256", "quantum-safe", null],
		["aes-128", "quantum-vulnerable", 2030],
		["sha-384", "quantum-safe", null],
		["sha-512", "quantum-safe", null],
		["sha-256", "quantum-vulnerable", 2030],
		["sha-512-256", "quantum-vulnerable", 2030],
		["rsa-2048", "quantum-vulnerable", 2033],
		["hyb-cnsa-kem", "quantum-safe", null],
		["hyb-non-cnsa-kem", "quantum-vulnerable", 2033],
		["hyb-cnsa-sig", "quantum-safe", null],
		["hyb-bp-sig", "quantum-vulnerable", 2033],
		["hyb-65-sig", "quantum-vulnerable", 2033],
	}

	# AES-128 and SHA-256 carry the exact reason "below CNSA 2.0 parameters".
	every ref in {"aes-128", "sha-256", "ml-kem-768", "hyb-non-cnsa-kem"} {
		some v in verdicts
		v["bom-ref"] == ref
		v.reason == "below CNSA 2.0 parameters"
	}
}

test_cnsa_2_0_categories_set_deadlines if {
	rsa := algorithm("rsa", "RSA-2048", "pke", "1.2.840.113549.1.1.1")
	expected := {
		"web-browsers-servers-and-cloud-services": 2033,
		"software-and-firmware-signing": 2030,
		"traditional-networking-equipment": 2030,
		"operating-systems": 2033,
		"niche-equipment": 2033,
		"custom-applications-and-legacy-equipment": 2033,
	}
	every category, year in expected {
		verdicts := policies.quantum_safe.verdicts with input as {
			"profile": "cnsa-2.0",
			"cnsa_category": category,
			"components": [rsa],
		}
		some v in verdicts
		v.deadline == year
	}
}

test_fail_before_gates_by_deadline if {
	components := [
		algorithm("aes-128", "AES-128-GCM", "ae", "2.16.840.1.101.3.4.1.6"),
		algorithm("rsa-2048", "RSA-2048", "pke", "1.2.840.113549.1.1.1"),
		material("rsa-key", "rsa-2048"),
	]

	# Under CNSA 2.0 default category: AES-128 deadline is 2030, RSA-2048 and its key are 2033.
	denied_2029 := policies.quantum_safe.deny with input as {"profile": "cnsa-2.0", "fail_before": 2029, "components": components}
	count(denied_2029) == 0

	denied_2030 := policies.quantum_safe.deny with input as {"profile": "cnsa-2.0", "fail_before": 2030, "components": components}
	{d["bom-ref"] | some d in denied_2030} == {"aes-128"}

	denied_2033 := policies.quantum_safe.deny with input as {"profile": "cnsa-2.0", "fail_before": 2033, "components": components}
	{d["bom-ref"] | some d in denied_2033} == {"aes-128", "rsa-2048", "rsa-key"}
}

test_fail_before_always_denies_weak if {
	components := [{"bom-ref": "md5", "type": "cryptographic-asset", "name": "MD5", "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "hash"}}}]
	denied := policies.quantum_safe.deny with input as {"fail_before": 2025, "components": components}
	count(denied) == 1
}

test_weak_random_reason_names_its_security_uses if {
	c := {
		"type": "cryptographic-asset", "bom-ref": "r", "name": "java.util.Random",
		"cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "other", "classicalSecurityLevel": 0}},
		"evidence": {"occurrences": [
			{"location": "A.java", "line": 3, "additionalContext": "predictable generator feeds a token"},
			{"location": "A.java", "line": 9, "additionalContext": "predictable generator feeds a password"},
			{"location": "B.java", "line": 4, "additionalContext": "predictable generator feeds a token"},
		]},
	}
	policies.classification(c) == "weak"
	policies.verdict(c).reason == "Predictable generator feeds a password, a token"
}

test_kotlin_random_is_weak if {
	c := {
		"type": "cryptographic-asset", "bom-ref": "r", "name": "kotlin.random.Random",
		"cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "other", "classicalSecurityLevel": 0}},
		"evidence": {"occurrences": [{"location": "A.kt", "line": 3, "additionalContext": "predictable generator feeds an IV"}]},
	}
	policies.classification(c) == "weak"
	policies.verdict(c).reason == "Predictable generator feeds an IV"
}

test_weak_random_without_a_named_use_keeps_the_generic_reason if {
	c := {
		"type": "cryptographic-asset", "bom-ref": "r", "name": "ThreadLocalRandom",
		"cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "other"}},
		"evidence": {"occurrences": [{"location": "A.java", "line": 3, "additionalContext": "rnd"}]},
	}
	policies.verdict(c).reason == "Not a cryptographic random number generator: its output is predictable"
}

weak_random_component(contexts) := {
	"type": "cryptographic-asset", "bom-ref": "r", "name": "java.util.Random",
	"cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "other", "classicalSecurityLevel": 0}},
	"evidence": {"occurrences": [o |
		some i, context in contexts
		o := {"location": "A.java", "line": i + 1, "additionalContext": concat("", ["predictable generator feeds ", context])}
	]},
}

test_weak_random_reason_names_each_use_once if {
	q := " (predictable before commons-lang3 3.16)"
	mixed := weak_random_component(["a token", concat("", ["a token", q])])
	policies.verdict(mixed).reason == "Predictable generator feeds a token"
	qualified := weak_random_component([concat("", ["a token", q]), concat("", ["a password", q])])
	policies.verdict(qualified).reason == concat("", ["Predictable generator feeds a password, a token", q])
}

# Certificates follow their signature algorithm and subject public key.
certificate(ref, signature_ref, key_ref) := {
	"type": "cryptographic-asset", "bom-ref": ref, "name": ref,
	"cryptoProperties": {
		"assetType": "certificate",
		"certificateProperties": {"signatureAlgorithmRef": signature_ref, "subjectPublicKeyRef": key_ref},
	},
}

public_key(ref, algorithm_ref) := {
	"type": "cryptographic-asset", "bom-ref": ref, "name": ref,
	"cryptoProperties": {
		"assetType": "related-crypto-material",
		"relatedCryptoMaterialProperties": {"type": "public-key", "algorithmRef": algorithm_ref},
	},
}

test_certificate_takes_the_worst_of_signature_and_key if {
	bom := {"components": [
		algorithm("sha256rsa", "RSA-PKCS1-1.5-SHA-256", "signature", "1.2.840.113549.1.1.11"),
		algorithm("sha1rsa", "RSA-PKCS1-1.5-SHA-1", "signature", "1.2.840.113549.1.1.5"),
		algorithm("rsa-2048", "RSA-2048", "pke", "1.2.840.113549.1.1.1"),
		algorithm("rsa-1024", "RSA-1024", "pke", "1.2.840.113549.1.1.1"),
		algorithm("ml-dsa", "ML-DSA-65", "signature", "2.16.840.1.101.3.4.3.18"),
		public_key("key-2048", "rsa-2048"),
		public_key("key-1024", "rsa-1024"),
		public_key("key-ml-dsa", "ml-dsa"),
		certificate("modern", "sha256rsa", "key-2048"),
		certificate("sha1-signed", "sha1rsa", "key-2048"),
		certificate("small-key", "sha256rsa", "key-1024"),
		certificate("pq", "ml-dsa", "key-ml-dsa"),
		{"type": "cryptographic-asset", "bom-ref": "code-cert", "name": "X.509", "cryptoProperties": {"assetType": "certificate"}},
	]}
	verdicts := policies.quantum_safe.verdicts with input as bom
	results := {[v["bom-ref"], v.result] | some v in verdicts; v.rule == "linked_algorithm"; startswith(v["bom-ref"], "key-") == false}
	results == {
		["modern", "quantum-vulnerable"],
		["sha1-signed", "weak"],
		["small-key", "weak"],
		["pq", "quantum-safe"],
		["code-cert", "unknown"],
	}
}

test_certificate_related_assets_in_1_7 if {
	bom := {"components": [
		algorithm("sha1rsa", "RSA-PKCS1-1.5-SHA-1", "signature", "1.2.840.113549.1.1.5"),
		{
			"type": "cryptographic-asset", "bom-ref": "cert", "name": "cert",
			"cryptoProperties": {
				"assetType": "certificate",
				"certificateProperties": {"relatedCryptographicAssets": [{"type": "algorithm", "ref": "sha1rsa"}]},
			},
		},
	]}
	verdicts := policies.quantum_safe.verdicts with input as bom
	{[v["bom-ref"], v.result] | some v in verdicts} == {["sha1rsa", "weak"], ["cert", "weak"]}
}

test_certificate_deadline_is_the_earliest_linked_deadline if {
	bom := {
		"profile": "nist-ir-8547",
		"components": [
			algorithm("sha256rsa", "RSA-PKCS1-1.5-SHA-256", "signature", "1.2.840.113549.1.1.11"),
			algorithm("rsa-2048", "RSA-2048", "pke", "1.2.840.113549.1.1.1"),
			public_key("key-2048", "rsa-2048"),
			certificate("cert", "sha256rsa", "key-2048"),
		],
	}
	verdicts := policies.quantum_safe.verdicts with input as bom
	some v in verdicts
	v["bom-ref"] == "cert"
	v.result == "quantum-vulnerable"
	v.deadline == 2030
}

protocol(ref, name, version, suites) := {
	"type": "cryptographic-asset", "bom-ref": ref, "name": name,
	"cryptoProperties": {
		"assetType": "protocol",
		"protocolProperties": {"type": "tls", "version": version, "cipherSuites": [{"name": s} | some s in suites]},
	},
}

test_weak_tls_versions_and_suites if {
	bom := {"components": [
		protocol("tls10", "TLSv1.0", "1.0", []),
		protocol("tls1", "TLSv1", "1", []),
		protocol("tls11", "TLSv1.1", "1.1", []),
		protocol("ssl3", "SSLv3.0", "3.0", []),
		protocol("tls12", "TLSv1.2", "1.2", []),
		protocol("tls13", "TLSv1.3", "1.3", []),
		{"type": "cryptographic-asset", "bom-ref": "tls", "name": "TLS", "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls"}}},
		protocol("rc4", "TLS", "", ["TLS_AES_128_GCM_SHA256", "TLS_RSA_WITH_RC4_128_SHA"]),
		protocol("3des", "TLS", "", ["DES-CBC3-SHA"]),
		protocol("anon", "TLS", "", ["TLS_DH_anon_WITH_AES_128_CBC_SHA"]),
		protocol("good", "TLS", "", ["ECDHE-RSA-AES128-GCM-SHA256", "HIGH"]),
	]}
	verdicts := policies.quantum_safe.verdicts with input as bom
	{[v["bom-ref"], v.rule, v.result] | some v in verdicts} == {
		["tls10", "tls_protocol", "weak"],
		["tls1", "tls_protocol", "weak"],
		["tls11", "tls_protocol", "weak"],
		["ssl3", "tls_protocol", "weak"],
		["rc4", "tls_protocol", "weak"],
		["3des", "tls_protocol", "weak"],
		["anon", "tls_protocol", "weak"],
	}
	some rc4 in verdicts
	rc4["bom-ref"] == "rc4"
	rc4.reason == "Weak cipher suites enabled: TLS_RSA_WITH_RC4_128_SHA"
	denied := policies.quantum_safe.deny with input as bom
	count(denied) == 7
}

cipher_string(ref, value) := object.union(
	protocol(ref, "TLS", "", []),
	{"properties": [{"name": "gerion:cbom:cipher-string", "value": value}]},
)

test_weak_cipher_string_keywords if {
	bom := {"components": [
		cipher_string("low", "HIGH:LOW"),
		cipher_string("exp", "EXP:ECDHE+AESGCM"),
		cipher_string("sslv2", "SSLv2"),
		cipher_string("anull", "aNULL"),
		cipher_string("high", "HIGH:ECDHE+AESGCM"),
	]}
	verdicts := policies.quantum_safe.verdicts with input as bom
	{v["bom-ref"] | some v in verdicts} == {"low", "exp", "sslv2", "anull"}
}

test_cipher_string_exclusions_are_not_weak if {
	bom := {"components": [
		cipher_string("excluded", "HIGH:!aNULL:!MD5:-RC4"),
		cipher_string("moved", "HIGH:+RC4"),
		cipher_string("cut", "HIGH:LOW…"),
	]}
	verdicts := policies.quantum_safe.verdicts with input as bom
	{[v["bom-ref"], v.reason] | some v in verdicts} == {
		["moved", "Weak cipher suites enabled: RC4"],
		["cut", "Weak cipher suites enabled: LOW"],
	}
}

test_dtls_1_0_and_sslv2_hello_are_weak if {
	bom := {"components": [
		{"type": "cryptographic-asset", "bom-ref": "dtls10", "name": "DTLSv1.0", "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "dtls", "version": "1.0"}}},
		{"type": "cryptographic-asset", "bom-ref": "dtls10-16", "name": "DTLSv1.0", "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "other", "version": "1.0"}}},
		{"type": "cryptographic-asset", "bom-ref": "dtls12", "name": "DTLSv1.2", "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "dtls", "version": "1.2"}}},
		{"type": "cryptographic-asset", "bom-ref": "hello", "name": "SSLv2Hello", "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls"}}},
	]}
	verdicts := policies.quantum_safe.verdicts with input as bom
	{v["bom-ref"] | some v in verdicts} == {"dtls10", "dtls10-16", "hello"}
}

test_weak_password_based_encryption if {
	cases := [
		["PBEWithMD5AndDES", "weak"],
		["PBEWithSHA1AndRC2_40", "weak"],
		["PBEWithSHA1AndDESede", "weak"],
		["PBEWithHmacSHA256AndAES_256", "na"],
	]
	every row in cases {
		c := {
			"type": "cryptographic-asset", "bom-ref": "x", "name": row[0],
			"cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "block-cipher"}},
		}
		verdicts := policies.quantum_safe.verdicts with input as {"components": [c]}
		some v in verdicts
		v.result == row[1]
	}
}

test_cnsa_needs_the_ml_kem_parameter_set if {
	c := {
		"type": "cryptographic-asset", "bom-ref": "x", "name": "ML-KEM",
		"cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "kem"}},
	}
	verdicts := policies.quantum_safe.verdicts with input as {"components": [c], "profile": "cnsa-2.0"}
	some v in verdicts
	v.result != "quantum-safe"
}
