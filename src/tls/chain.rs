//! The order of a served certificate chain (#424, v0.4.24): the PEM of
//! `cert_file` (with `chain_file`), `PUT /certs/{name}`, the upstream client
//! certificate and the control API's certificate may hold the certificates in
//! any order. `order` sends leaf → its issuer → … .
//!
//! - The leaf is the certificate whose public key is the private key's (without
//!   a key, the first one that is not a CA). When several end-entity
//!   certificates hold the key (a renewal written next to the old one), the one
//!   valid now with the latest notAfter wins (else the latest notAfter); the
//!   others are left out and named in `Ordered::superseded`.
//! - Input already in order is returned as it is, byte for byte, with nothing
//!   left out: the leaf first and each certificate's issuer name equal to the
//!   next one's subject (the rule rproxy checked before v0.4.24). That keeps
//!   chains whose signatures this build cannot check (RSA under 2048 or over
//!   8192 bits), cross-signed and two-path chains exactly as written.
//! - Otherwise the path is followed from the leaf: a link needs the issuer's
//!   subject to be the certificate's issuer (the raw DER) and the authority key
//!   identifier to match the issuer's subject key identifier when both are
//!   there. Among those, one whose signature verifies first, then one whose
//!   signature cannot be checked, then (when every signature fails) the first
//!   by name: the order only decides what is sent, the client decides trust.
//!   Ties go to the earlier certificate in the input. The path ends at a
//!   self-signed certificate (a root: it stays at the end) or where no issuer
//!   is left.
//! - Certificates tied to the path (another version of a certificate on it with
//!   the same subject, e.g. a cross-signed root; one that issued or was issued
//!   by a certificate on the path or tied to it) are sent after the path, in
//!   input order. Only unrelated certificates are left out (`Ordered::dropped`).
//! - When the leaf has no issuer among the input, is not self-signed, and
//!   unrelated certificates were left out, the chain file most likely holds the
//!   wrong CA: `OrderError::NoIssuer`. A leaf alone is fine.
//! - At most `MAX_CERTS` distinct certificates.
//! - When no certificate holds the key, the input is returned unchanged, so the
//!   check that the key belongs to the certificate reports it as before.

use std::collections::HashSet;

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use x509_parser::certificate::X509Certificate;
use x509_parser::error::X509Error;
use x509_parser::extensions::ParsedExtension;

/// Distinct certificates one chain may hold.
pub const MAX_CERTS: usize = 64;

/// How many names a warning lists before "and N more".
const SHOWN: usize = 8;

/// A chain put in order.
#[derive(Debug, PartialEq, Eq)]
pub struct Ordered {
	/// Leaf first, then each certificate's issuer, then the certificates tied to the path.
	pub chain: Vec<CertificateDer<'static>>,
	/// Subjects (control characters escaped) of the unrelated certificates left out.
	pub dropped: Vec<String>,
	/// Subjects of older end-entity certificates with the same key, left out.
	pub superseded: Vec<String>,
}

impl Ordered {
	/// What to tell the operator (empty when nothing was left out).
	pub fn notes(&self) -> Vec<String> {
		let mut notes = vec![];
		if !self.dropped.is_empty() {
			notes.push(format!("left out of the chain (not related to the certificate): {}", listed(&self.dropped)));
		}
		if !self.superseded.is_empty() {
			notes.push(format!("left out of the chain (another certificate with the same key is used): {}", listed(&self.superseded)));
		}
		notes
	}
}

/// Why a chain cannot be put in order.
#[derive(Debug, PartialEq, Eq)]
pub enum OrderError {
	/// A certificate does not parse (x509-parser's message).
	Parse(String),
	/// More than `MAX_CERTS` distinct certificates.
	TooMany(usize),
	/// The leaf's issuer is not among the certificates, and the others are unrelated.
	NoIssuer { issuer: String, dropped: Vec<String> },
}

impl std::fmt::Display for OrderError {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			OrderError::Parse(e) => write!(f, "{e}"),
			OrderError::TooMany(n) => write!(f, "{n} certificates; a chain may hold at most {MAX_CERTS}"),
			OrderError::NoIssuer { issuer, dropped } => write!(
				f,
				"the chain does not hold the issuer of the certificate ({issuer}); the other certificates are not related to it ({}): attach the CA that issued it",
				listed(dropped)
			),
		}
	}
}

/// The first `SHOWN` names, then how many more.
fn listed(names: &[String]) -> String {
	let mut s = names.iter().take(SHOWN).cloned().collect::<Vec<_>>().join("; ");
	if names.len() > SHOWN {
		s.push_str(&format!("; and {} more", names.len() - SHOWN));
	}
	s
}

/// A distinguished name for logs and messages, control characters escaped.
fn shown(name: &impl std::fmt::Display) -> String {
	name.to_string().chars().flat_map(|c| if c.is_control() { c.escape_unicode().collect::<Vec<_>>() } else { vec![c] }).collect()
}

/// Puts `certs` in serving order. `key_spki`: the DER SubjectPublicKeyInfo of
/// the private key, when there is one. `now`: Unix seconds, for choosing among
/// several certificates with the key.
pub fn order(certs: Vec<CertificateDer<'static>>, key_spki: Option<&[u8]>, now: i64) -> Result<Ordered, OrderError> {
	let unique = dedup(certs);
	if unique.len() > MAX_CERTS {
		return Err(OrderError::TooMany(unique.len()));
	}
	let parsed: Vec<X509Certificate<'_>> = unique
		.iter()
		.map(|c| x509_parser::parse_x509_certificate(c.as_ref()).map(|(_, x)| x).map_err(|e| OrderError::Parse(e.to_string())))
		.collect::<Result<_, _>>()?;
	let unchanged = || Ordered { chain: unique.clone(), dropped: vec![], superseded: vec![] };
	let Some((leaf, others)) = pick_leaf(&parsed, key_spki, now) else { return Ok(unchanged()) };
	if leaf == 0 && in_order(&parsed) {
		return Ok(unchanged());
	}

	let mut used = vec![false; parsed.len()];
	for i in &others {
		used[*i] = true;
	}
	let mut path = vec![leaf];
	used[leaf] = true;
	let mut cur = leaf;
	while !self_signed(&parsed[cur]) {
		let Some(next) = issuer_of(&parsed[cur], &parsed, &used) else { break };
		used[next] = true;
		path.push(next);
		cur = next;
	}
	let no_issuer = path.len() == 1 && !self_signed(&parsed[leaf]);

	// certificates tied to the path, until nothing more joins
	let mut tied: Vec<usize> = path.clone();
	loop {
		let joins: Vec<usize> = (0..parsed.len()).filter(|i| !used[*i] && tied.iter().any(|t| related(&parsed[*i], &parsed[*t]))).collect();
		if joins.is_empty() {
			break;
		}
		for i in joins {
			used[i] = true;
			tied.push(i);
		}
	}
	let mut extra: Vec<usize> = tied[path.len()..].to_vec();
	extra.sort_unstable();

	let dropped: Vec<String> = (0..parsed.len()).filter(|i| !used[*i]).map(|i| shown(parsed[i].subject())).collect();
	if no_issuer && !dropped.is_empty() {
		return Err(OrderError::NoIssuer { issuer: shown(parsed[leaf].issuer()), dropped });
	}
	let superseded = others.iter().map(|i| shown(parsed[*i].subject())).collect();
	let chain = path.iter().chain(&extra).map(|i| unique[*i].clone()).collect();
	Ok(Ordered { chain, dropped, superseded })
}

/// `order` with the public key of `key` (PEM-decoded private key). When the crypto
/// provider (aws-lc-rs, #439) cannot load the key, the leaf is the first certificate
/// that is not a CA.
pub fn order_for_key(certs: Vec<CertificateDer<'static>>, key: &PrivateKeyDer<'_>, now: i64) -> Result<Ordered, OrderError> {
	let signing = crate::tls::crypto_provider().key_provider.load_private_key(key.clone_key()).ok();
	let spki = signing.as_ref().and_then(|s| s.public_key());
	order(certs, spki.as_ref().map(|k| k.as_ref()), now)
}

/// The certificates in input order, each once (a hash set, not pairwise comparison).
fn dedup(certs: Vec<CertificateDer<'static>>) -> Vec<CertificateDer<'static>> {
	let keep: Vec<bool> = {
		let mut seen: HashSet<&[u8]> = HashSet::with_capacity(certs.len());
		certs.iter().map(|c| seen.insert(c.as_ref())).collect()
	};
	certs.into_iter().zip(keep).filter_map(|(c, k)| k.then_some(c)).collect()
}

/// The order rproxy required before v0.4.24: each certificate's issuer is the next one's subject.
fn in_order(parsed: &[X509Certificate<'_>]) -> bool {
	parsed.windows(2).all(|p| p[0].issuer().as_raw() == p[1].subject().as_raw())
}

/// The leaf and the other end-entity certificates holding the same key (left
/// out). With a key: among the non-CA certificates holding it, the one valid at
/// `now` with the latest notAfter, else the latest notAfter (a CA holding the
/// key only when no end-entity certificate does). Without a key: the first that
/// is not a CA, else the first.
fn pick_leaf(parsed: &[X509Certificate<'_>], key_spki: Option<&[u8]>, now: i64) -> Option<(usize, Vec<usize>)> {
	let Some(spki) = key_spki else {
		return parsed.iter().position(|c| !is_ca(c)).or((!parsed.is_empty()).then_some(0)).map(|i| (i, vec![]));
	};
	let holds = |c: &X509Certificate<'_>| c.public_key().raw == spki;
	let leaves: Vec<usize> = (0..parsed.len()).filter(|i| holds(&parsed[*i]) && !is_ca(&parsed[*i])).collect();
	if leaves.is_empty() {
		return parsed.iter().position(holds).map(|i| (i, vec![]));
	}
	let rank = |i: usize| {
		let v = parsed[i].validity();
		let valid = v.not_before.timestamp() <= now && now < v.not_after.timestamp();
		// ties go to the earlier certificate (max_by_key keeps the last maximum: the index is reversed)
		(valid, v.not_after.timestamp(), std::cmp::Reverse(i))
	};
	let best = leaves.iter().copied().max_by_key(|i| rank(*i))?;
	Some((best, leaves.into_iter().filter(|i| *i != best).collect()))
}

fn is_ca(c: &X509Certificate<'_>) -> bool {
	c.basic_constraints().ok().flatten().is_some_and(|bc| bc.value.ca)
}

/// Self-signed (not only self-issued: the signature is its own key's).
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

/// The issuer of `cur` among the unused certificates (see the module comment).
fn issuer_of(cur: &X509Certificate<'_>, parsed: &[X509Certificate<'_>], used: &[bool]) -> Option<usize> {
	let (aki, _) = key_ids(cur);
	let (mut unverifiable, mut by_name) = (None, None);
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
			Err(X509Error::SignatureVerificationError) => {}
			Err(_) if unverifiable.is_none() => unverifiable = Some(i),
			Err(_) => {}
		}
		if by_name.is_none() {
			by_name = Some(i);
		}
	}
	unverifiable.or(by_name)
}

/// Whether `a` belongs with `b`: the same subject (another version of it), or
/// one names the other as its issuer.
fn related(a: &X509Certificate<'_>, b: &X509Certificate<'_>) -> bool {
	let (sa, sb) = (a.subject().as_raw(), b.subject().as_raw());
	sa == sb || a.issuer().as_raw() == sb || b.issuer().as_raw() == sa
}

#[cfg(test)]
mod tests {
	use super::*;
	use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose, PublicKeyData};
	use rustls::pki_types::pem::PemObject;

	const NOW: i64 = 1_800_000_000;

	struct Pki {
		root: CertificateDer<'static>,
		int1: CertificateDer<'static>,
		int2: CertificateDer<'static>,
		leaf: CertificateDer<'static>,
		leaf_key: KeyPair,
		/// Another root, and an intermediate with int1's name but another key.
		stranger: CertificateDer<'static>,
		fake_int1: CertificateDer<'static>,
		int2_key: KeyPair,
	}

	fn ca(cn: &str) -> CertificateParams {
		let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
		p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
		p.distinguished_name.push(DnType::CommonName, cn);
		p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::DigitalSignature];
		p
	}

	fn leaf_params(name: &str) -> CertificateParams {
		let mut p = CertificateParams::new(vec![name.to_string()]).unwrap();
		p.distinguished_name.push(DnType::CommonName, name);
		p
	}

	/// root → intermediate 1 → intermediate 2 → leaf.
	fn pki() -> Pki {
		let root_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
		let root = ca("root").self_signed(&root_key).unwrap();
		let k1 = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
		let int1 = ca("int1").signed_by(&k1, &Issuer::from_ca_cert_der(root.der(), &root_key).unwrap()).unwrap();
		let k2 = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
		let int2 = ca("int2").signed_by(&k2, &Issuer::from_ca_cert_der(int1.der(), &k1).unwrap()).unwrap();
		let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
		let leaf = leaf_params("leaf.test").signed_by(&leaf_key, &Issuer::from_ca_cert_der(int2.der(), &k2).unwrap()).unwrap();
		let sk = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
		let stranger = ca("stranger").self_signed(&sk).unwrap();
		let fk = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
		let fake_int1 = ca("int1").signed_by(&fk, &Issuer::from_ca_cert_der(root.der(), &root_key).unwrap()).unwrap();
		Pki {
			root: root.der().clone(),
			int1: int1.der().clone(),
			int2: int2.der().clone(),
			leaf: leaf.der().clone(),
			leaf_key,
			stranger: stranger.der().clone(),
			fake_int1: fake_int1.der().clone(),
			int2_key: k2,
		}
	}

	fn run(p: &Pki, input: Vec<&CertificateDer<'static>>, key: bool) -> Ordered {
		let spki = p.leaf_key.subject_public_key_info();
		order(input.into_iter().cloned().collect(), key.then_some(spki.as_slice()), NOW).unwrap()
	}

	fn owned(certs: &[&CertificateDer<'static>]) -> Vec<CertificateDer<'static>> {
		certs.iter().map(|c| (*c).clone()).collect()
	}

	fn as_is(certs: &[&CertificateDer<'static>]) -> Ordered {
		Ordered { chain: owned(certs), dropped: vec![], superseded: vec![] }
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
			// the impostor named int1 is kept: in order by name, as before
			(vec![&p.leaf, &p.int2, &p.fake_int1, &p.root], true),
		] {
			assert_eq!(run(&p, input.clone(), key), as_is(&input));
		}
	}

	#[test]
	fn any_order_comes_out_leaf_first() {
		let p = pki();
		let want = owned(&[&p.leaf, &p.int2, &p.int1]);
		let with_root = owned(&[&p.leaf, &p.int2, &p.int1, &p.root]);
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
				assert!(o.dropped.is_empty() && o.superseded.is_empty());
			}
		}
	}

	#[test]
	fn duplicates_are_merged_and_strangers_dropped() {
		let p = pki();
		let o = run(&p, vec![&p.int2, &p.leaf, &p.int2, &p.stranger, &p.leaf, &p.int1], true);
		assert_eq!(o.chain, owned(&[&p.leaf, &p.int2, &p.int1]));
		assert_eq!(o.dropped, vec!["CN=stranger".to_string()]);
		assert_eq!(o.notes(), vec!["left out of the chain (not related to the certificate): CN=stranger".to_string()]);
		// a duplicate alone changes nothing else
		assert_eq!(run(&p, vec![&p.leaf, &p.int2, &p.leaf], true), as_is(&[&p.leaf, &p.int2]));
	}

	#[test]
	fn a_same_named_intermediate_with_another_key_follows_the_path() {
		let p = pki();
		// shuffled: int2 verifies with int1, not with the impostor of the same name, which goes after the path
		let o = run(&p, vec![&p.fake_int1, &p.int2, &p.leaf, &p.int1], true);
		assert_eq!(o.chain, owned(&[&p.leaf, &p.int2, &p.int1, &p.fake_int1]));
		assert!(o.dropped.is_empty());
	}

	#[test]
	fn the_key_picks_the_leaf() {
		let p = pki();
		// a key no certificate holds: the input stays, for the key check to report
		let other = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
		let o = order(vec![p.int2.clone(), p.leaf.clone()], Some(other.subject_public_key_info().as_slice()), NOW).unwrap();
		assert_eq!(o, as_is(&[&p.int2, &p.leaf]));
		assert!(matches!(order(vec![CertificateDer::from(vec![1u8, 2, 3])], None, NOW), Err(OrderError::Parse(_))));
		// the leaf's key picks it even behind its issuers
		let pkcs8 = PrivateKeyDer::Pkcs8(p.leaf_key.serialize_der().into());
		let o = order_for_key(vec![p.int1.clone(), p.int2.clone(), p.leaf.clone()], &pkcs8, NOW).unwrap();
		assert_eq!(o.chain, owned(&[&p.leaf, &p.int2, &p.int1]));
	}

	#[test]
	fn the_renewed_leaf_wins_over_the_old_one() {
		let p = pki();
		let issuer = Issuer::from_ca_cert_der(&p.int2, &p.int2_key).unwrap();
		let with_validity = |from: i64, until: i64| {
			let mut params = leaf_params("leaf.test");
			params.not_before = time::OffsetDateTime::from_unix_timestamp(from).unwrap();
			params.not_after = time::OffsetDateTime::from_unix_timestamp(until).unwrap();
			params.signed_by(&p.leaf_key, &issuer).unwrap().der().clone()
		};
		let old = with_validity(NOW - 400 * 86_400, NOW - 86_400);
		let new = with_validity(NOW - 86_400, NOW + 90 * 86_400);
		let future = with_validity(NOW + 86_400, NOW + 400 * 86_400);
		// the expired one first, the renewal after it: the renewal is served, the old one left out
		let o = run(&p, vec![&old, &new, &p.int2, &p.int1], true);
		assert_eq!(o.chain, owned(&[&new, &p.int2, &p.int1]));
		assert_eq!(o.superseded, vec!["CN=leaf.test".to_string()]);
		assert!(o.notes()[0].contains("same key"), "{:?}", o.notes());
		// one not valid yet loses to the valid one even with a later notAfter
		let o = run(&p, vec![&future, &new, &p.int2], true);
		assert_eq!(o.chain, owned(&[&new, &p.int2]));
		// none valid: the latest notAfter
		let o = run(&p, vec![&old, &future, &p.int2], true);
		assert_eq!(o.chain, owned(&[&future, &p.int2]));
	}

	#[test]
	fn a_missing_issuer_with_strangers_is_an_error() {
		let p = pki();
		let e = order(owned(&[&p.leaf, &p.stranger, &p.int1]), Some(p.leaf_key.subject_public_key_info().as_slice()), NOW).unwrap_err();
		assert!(matches!(&e, OrderError::NoIssuer { issuer, .. } if issuer == "CN=int2"), "{e:?}");
		assert!(e.to_string().contains("does not hold the issuer of the certificate (CN=int2)"), "{e}");
		// a leaf alone is fine; so is a leaf with only its own other versions
		assert_eq!(run(&p, vec![&p.leaf], true), as_is(&[&p.leaf]));
	}

	#[test]
	fn too_many_certificates_are_refused() {
		let mut certs = vec![];
		for i in 0..=MAX_CERTS {
			let k = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
			certs.push(ca(&format!("ca{i}")).self_signed(&k).unwrap().der().clone());
		}
		assert_eq!(order(certs.clone(), None, NOW), Err(OrderError::TooMany(MAX_CERTS + 1)));
		// duplicates do not count
		let mut few = certs[..MAX_CERTS].to_vec();
		few.extend(certs[..10].iter().cloned());
		assert!(order(few, None, NOW).is_ok());
	}

	#[test]
	fn warnings_list_a_few_names_and_escape_control_characters() {
		let names: Vec<String> = (0..20).map(|i| format!("CN=n{i}")).collect();
		let s = listed(&names);
		assert!(s.starts_with("CN=n0; CN=n1") && s.ends_with("CN=n7; and 12 more"), "{s}");
		assert_eq!(shown(&"CN=a\nb\u{1b}"), "CN=a\\u{a}b\\u{1b}");
	}

	/// ISRG-like: R3 issued by X1; X1 both self-signed and cross-signed by DST (same key).
	#[test]
	fn cross_signed_two_path_chains() {
		let dst_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
		let dst = ca("DST").self_signed(&dst_key).unwrap();
		let x1_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
		let x1 = ca("X1").self_signed(&x1_key).unwrap();
		let x1_cross = ca("X1").signed_by(&x1_key, &Issuer::from_ca_cert_der(dst.der(), &dst_key).unwrap()).unwrap();
		let r3_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
		let r3 = ca("R3").signed_by(&r3_key, &Issuer::from_ca_cert_der(x1.der(), &x1_key).unwrap()).unwrap();
		let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
		let leaf = leaf_params("x.test").signed_by(&leaf_key, &Issuer::from_ca_cert_der(r3.der(), &r3_key).unwrap()).unwrap();
		let (dst, x1, x1_cross, r3, leaf) = (dst.der(), x1.der(), x1_cross.der(), r3.der(), leaf.der());
		let spki = leaf_key.subject_public_key_info();
		let go = |input: &[&CertificateDer<'static>]| order(owned(input), Some(spki.as_slice()), NOW).unwrap();
		// in order (the long path, as Let's Encrypt served it): unchanged
		assert_eq!(go(&[leaf, r3, x1_cross, dst]), as_is(&[leaf, r3, x1_cross, dst]));
		assert_eq!(go(&[leaf, r3, x1_cross]), as_is(&[leaf, r3, x1_cross]));
		// both versions of X1 written after R3 (not in order by name): nothing is dropped
		assert_eq!(go(&[leaf, r3, x1_cross, x1]).chain, owned(&[leaf, r3, x1_cross, x1]));
		// shuffled: the path to the self-signed X1, then the cross-signed X1 and DST that belong to it
		let o = go(&[x1, r3, leaf, x1_cross, dst]);
		assert_eq!(o.chain, owned(&[leaf, r3, x1, x1_cross, dst]));
		assert!(o.dropped.is_empty());
	}

	/// Self-issued but not self-signed (a key rollover: same name, signed by the old key).
	#[test]
	fn a_self_issued_certificate_is_not_a_root() {
		let old_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
		let root = ca("root").self_signed(&old_key).unwrap();
		let new_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
		let rollover = ca("root").signed_by(&new_key, &Issuer::from_ca_cert_der(root.der(), &old_key).unwrap()).unwrap();
		let new_issuer = Issuer::from_ca_cert_der(rollover.der(), &new_key).unwrap();
		let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
		let leaf = leaf_params("r.test").signed_by(&leaf_key, &new_issuer).unwrap();
		let (root, rollover, leaf) = (root.der(), rollover.der(), leaf.der());
		let o = order(owned(&[root, leaf, rollover]), Some(leaf_key.subject_public_key_info().as_slice()), NOW).unwrap();
		assert_eq!(o.chain, owned(&[leaf, rollover, root]));
	}

	fn fixture(name: &str) -> Vec<u8> {
		std::fs::read(format!("{}/tests/fixtures/chain/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
	}

	/// ring cannot check signatures of a 1024-bit RSA issuer.
	#[test]
	fn a_1024_bit_rsa_intermediate() {
		let cert = |name: &str| CertificateDer::from_pem_slice(&fixture(name)).unwrap();
		let (leaf, int, root) = (cert("rsa1024-leaf.pem"), cert("rsa1024-intermediate.pem"), cert("rsa1024-root.pem"));
		let key = PrivateKeyDer::from_pem_slice(&fixture("rsa1024-leaf.key")).unwrap();
		// in order: as written
		for input in [vec![&leaf, &int], vec![&leaf, &int, &root]] {
			assert_eq!(order_for_key(owned(&input), &key, NOW).unwrap(), as_is(&input));
		}
		// shuffled: the signature cannot be checked, the name and key identifier still link them
		let o = order_for_key(owned(&[&root, &leaf, &int]), &key, NOW).unwrap();
		assert_eq!(o.chain, owned(&[&leaf, &int, &root]));
	}
}
