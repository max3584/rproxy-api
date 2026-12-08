//! The order of a served certificate chain (#424, v0.4.24): the PEM of
//! `cert_file` (with `chain_file`), `PUT /certs/{name}`, the upstream client
//! certificate and the control API's certificate may hold the certificates in
//! any order. `order` picks the end-entity certificate (the one whose public
//! key is the private key's; without a key, the first one that is not a CA),
//! then follows issuer → subject from it, and sends leaf → its issuer → … .
//!
//! - A link needs the issuer's subject to be the certificate's issuer (the raw
//!   DER), the authority key identifier to match the issuer's subject key
//!   identifier when both are there, and the signature to verify with the
//!   issuer's key (an algorithm this build cannot check does not rule a link out;
//!   a signature that fails does). Among several issuers, the first in the input wins.
//! - The path ends at a self-signed certificate (a root: it stays at the end, as
//!   before) or where no issuer is left.
//! - Certificates off the path (another PKI, an old intermediate) are dropped
//!   and named in `Ordered::dropped`, for a warning.
//! - Input already in order (leaf, intermediates towards the root, maybe the
//!   root) comes out byte for byte the same.
//! - When no certificate holds the key, the input is returned unchanged, so the
//!   check that the key belongs to the certificate reports it as before.

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use x509_parser::certificate::X509Certificate;
use x509_parser::error::X509Error;
use x509_parser::extensions::ParsedExtension;

/// A chain put in order.
#[derive(Debug, PartialEq, Eq)]
pub struct Ordered {
	/// Leaf first, then each certificate's issuer.
	pub chain: Vec<CertificateDer<'static>>,
	/// Subjects of the certificates that were not on the path (left out).
	pub dropped: Vec<String>,
	/// Whether `chain` differs from the input (other than by duplicates).
	pub reordered: bool,
}

/// Puts `certs` in serving order. `key_spki`: the DER SubjectPublicKeyInfo of
/// the private key, when there is one. Fails only when a certificate does not
/// parse (the message is x509-parser's).
pub fn order(certs: Vec<CertificateDer<'static>>, key_spki: Option<&[u8]>) -> Result<Ordered, String> {
	let mut unique: Vec<CertificateDer<'static>> = Vec::with_capacity(certs.len());
	for c in certs {
		if !unique.contains(&c) {
			unique.push(c);
		}
	}
	let parsed: Vec<X509Certificate<'_>> = unique
		.iter()
		.map(|c| x509_parser::parse_x509_certificate(c.as_ref()).map(|(_, x)| x).map_err(|e| e.to_string()))
		.collect::<Result<_, _>>()?;
	let Some(leaf) = pick_leaf(&parsed, key_spki) else {
		return Ok(Ordered { chain: unique.clone(), dropped: vec![], reordered: false });
	};
	let mut path = vec![leaf];
	let mut used = vec![false; parsed.len()];
	used[leaf] = true;
	loop {
		let cur = &parsed[*path.last().unwrap_or(&leaf)];
		if self_signed(cur) {
			break;
		}
		match issuer_of(cur, &parsed, &used) {
			Some(next) => {
				used[next] = true;
				path.push(next);
			}
			None => break,
		}
	}
	let dropped = (0..parsed.len()).filter(|i| !used[*i]).map(|i| parsed[i].subject().to_string()).collect();
	let reordered = path.iter().enumerate().any(|(pos, i)| pos != *i) || path.len() != parsed.len();
	let chain = path.iter().map(|i| unique[*i].clone()).collect();
	Ok(Ordered { chain, dropped, reordered })
}

/// `order` with the public key of `key` (PEM-decoded private key); a key ring
/// cannot load leaves the input as it is, for the caller's own error.
pub fn order_for_key(certs: Vec<CertificateDer<'static>>, key: &PrivateKeyDer<'_>) -> Result<Ordered, String> {
	let signing = rustls::crypto::ring::default_provider().key_provider.load_private_key(key.clone_key()).ok();
	let spki = signing.as_ref().and_then(|s| s.public_key());
	order(certs, spki.as_ref().map(|k| k.as_ref()))
}

/// The end-entity certificate: the first whose key is `key_spki`; without a
/// key, the first that is not a CA (else the first).
fn pick_leaf(parsed: &[X509Certificate<'_>], key_spki: Option<&[u8]>) -> Option<usize> {
	match key_spki {
		Some(spki) => {
			let holds = |c: &X509Certificate<'_>| c.public_key().raw == spki;
			// a CA with the same key (rare) only when no end-entity certificate has it
			parsed.iter().position(|c| holds(c) && !is_ca(c)).or_else(|| parsed.iter().position(holds))
		}
		None => parsed.iter().position(|c| !is_ca(c)).or((!parsed.is_empty()).then_some(0)),
	}
}

fn is_ca(c: &X509Certificate<'_>) -> bool {
	c.basic_constraints().ok().flatten().is_some_and(|bc| bc.value.ca)
}

fn self_signed(c: &X509Certificate<'_>) -> bool {
	c.subject().as_raw() == c.issuer().as_raw() && c.verify_signature(None).is_ok()
}

fn key_ids(c: &X509Certificate<'_>) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
	let (mut aki, mut ski) = (None, None);
	for ext in c.extensions() {
		match ext.parsed_extension() {
			ParsedExtension::AuthorityKeyIdentifier(a) => aki = a.key_identifier.as_ref().map(|k| k.0.to_vec()),
			ParsedExtension::SubjectKeyIdentifier(s) => ski = Some(s.0.to_vec()),
			_ => {}
		}
	}
	(aki, ski)
}

/// The issuer of `cur` among the unused certificates: a verified signature
/// first, then one whose signature this build cannot check; the input order
/// breaks ties.
fn issuer_of(cur: &X509Certificate<'_>, parsed: &[X509Certificate<'_>], used: &[bool]) -> Option<usize> {
	let (aki, _) = key_ids(cur);
	let mut unverifiable = None;
	for (i, cand) in parsed.iter().enumerate() {
		if used[i] || cand.subject().as_raw() != cur.issuer().as_raw() {
			continue;
		}
		if let (Some(a), (_, Some(s))) = (&aki, key_ids(cand)) {
			if *a != s {
				continue;
			}
		}
		match cur.verify_signature(Some(cand.public_key())) {
			Ok(()) => return Some(i),
			Err(X509Error::SignatureVerificationError) => continue,
			Err(_) if unverifiable.is_none() => unverifiable = Some(i),
			Err(_) => {}
		}
	}
	unverifiable
}

#[cfg(test)]
mod tests {
	use super::*;
	use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose, PublicKeyData};

	struct Pki {
		root: CertificateDer<'static>,
		int1: CertificateDer<'static>,
		int2: CertificateDer<'static>,
		leaf: CertificateDer<'static>,
		leaf_key: KeyPair,
		/// Another root, and an intermediate with int1's name but another key.
		stranger: CertificateDer<'static>,
		fake_int1: CertificateDer<'static>,
	}

	fn ca(cn: &str) -> CertificateParams {
		let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
		p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
		p.distinguished_name.push(DnType::CommonName, cn);
		p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::DigitalSignature];
		p
	}

	/// root → intermediate 1 → intermediate 2 → leaf.
	fn pki() -> Pki {
		let root_key = KeyPair::generate().unwrap();
		let root = ca("root").self_signed(&root_key).unwrap();
		let k1 = KeyPair::generate().unwrap();
		let int1 = ca("int1").signed_by(&k1, &Issuer::from_ca_cert_der(root.der(), &root_key).unwrap()).unwrap();
		let k2 = KeyPair::generate().unwrap();
		let int2 = ca("int2").signed_by(&k2, &Issuer::from_ca_cert_der(int1.der(), &k1).unwrap()).unwrap();
		let leaf_key = KeyPair::generate().unwrap();
		let leaf = CertificateParams::new(vec!["leaf.test".to_string()])
			.unwrap()
			.signed_by(&leaf_key, &Issuer::from_ca_cert_der(int2.der(), &k2).unwrap())
			.unwrap();
		let sk = KeyPair::generate().unwrap();
		let stranger = ca("stranger").self_signed(&sk).unwrap();
		let fk = KeyPair::generate().unwrap();
		let fake_int1 = ca("int1").signed_by(&fk, &Issuer::from_ca_cert_der(root.der(), &root_key).unwrap()).unwrap();
		Pki {
			root: root.der().clone(),
			int1: int1.der().clone(),
			int2: int2.der().clone(),
			leaf: leaf.der().clone(),
			leaf_key,
			stranger: stranger.der().clone(),
			fake_int1: fake_int1.der().clone(),
		}
	}

	fn run(p: &Pki, input: Vec<&CertificateDer<'static>>, key: bool) -> Ordered {
		let spki = p.leaf_key.subject_public_key_info();
		order(input.into_iter().cloned().collect(), key.then_some(spki.as_slice())).unwrap()
	}

	#[test]
	fn ordered_input_is_unchanged() {
		let p = pki();
		for (input, key) in [
			(vec![&p.leaf, &p.int2, &p.int1], true),
			(vec![&p.leaf, &p.int2, &p.int1, &p.root], true),
			(vec![&p.leaf, &p.int2], true),
			(vec![&p.leaf], true),
			(vec![&p.leaf, &p.int2, &p.int1, &p.root], false),
		] {
			let want: Vec<_> = input.iter().map(|c| (*c).clone()).collect();
			let o = run(&p, input, key);
			assert_eq!(o, Ordered { chain: want, dropped: vec![], reordered: false });
		}
	}

	#[test]
	fn any_order_comes_out_leaf_first() {
		let p = pki();
		let want = vec![p.leaf.clone(), p.int2.clone(), p.int1.clone()];
		let with_root = vec![p.leaf.clone(), p.int2.clone(), p.int1.clone(), p.root.clone()];
		for (input, expect) in [
			(vec![&p.int1, &p.int2, &p.leaf], &want),
			(vec![&p.int2, &p.leaf, &p.int1], &want),
			(vec![&p.int1, &p.leaf, &p.int2], &want),
			(vec![&p.root, &p.int1, &p.int2, &p.leaf], &with_root),
			(vec![&p.int2, &p.root, &p.leaf, &p.int1], &with_root),
		] {
			for key in [true, false] {
				let o = run(&p, input.clone(), key);
				assert_eq!(&o.chain, expect, "key {key}");
				assert!(o.reordered && o.dropped.is_empty());
			}
		}
	}

	#[test]
	fn duplicates_are_merged_and_strangers_dropped() {
		let p = pki();
		let o = run(&p, vec![&p.int2, &p.leaf, &p.int2, &p.stranger, &p.leaf, &p.int1], true);
		assert_eq!(o.chain, vec![p.leaf.clone(), p.int2.clone(), p.int1.clone()]);
		assert_eq!(o.dropped, vec!["CN=stranger".to_string()]);
		// a duplicate alone does not count as a change
		let o = run(&p, vec![&p.leaf, &p.int2, &p.leaf], true);
		assert_eq!((o.chain.len(), o.reordered), (2, false));
	}

	#[test]
	fn a_same_named_intermediate_with_another_key_is_not_linked() {
		let p = pki();
		// int2 was signed by int1's key: the impostor named int1 fails the signature (or the key identifier)
		let o = run(&p, vec![&p.leaf, &p.fake_int1, &p.int2, &p.int1], true);
		assert_eq!(o.chain, vec![p.leaf.clone(), p.int2.clone(), p.int1.clone()]);
		assert_eq!(o.dropped, vec!["CN=int1".to_string()]);
	}

	#[test]
	fn the_key_picks_the_leaf() {
		let p = pki();
		// a key no certificate holds: the input stays, for the key check to report
		let other = KeyPair::generate().unwrap();
		let o = order(vec![p.int2.clone(), p.leaf.clone()], Some(other.subject_public_key_info().as_slice())).unwrap();
		assert_eq!(o, Ordered { chain: vec![p.int2.clone(), p.leaf.clone()], dropped: vec![], reordered: false });
		assert!(order(vec![CertificateDer::from(vec![1u8, 2, 3])], None).is_err());
		// the leaf's key picks it even behind its issuers
		let pkcs8 = PrivateKeyDer::Pkcs8(p.leaf_key.serialize_der().into());
		let o = order_for_key(vec![p.int1.clone(), p.int2.clone(), p.leaf.clone()], &pkcs8).unwrap();
		assert_eq!(o.chain, vec![p.leaf.clone(), p.int2.clone(), p.int1.clone()]);
	}
}
