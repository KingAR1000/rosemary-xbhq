//! Whether a certificate chain is good for what a policy asks of it.

use rustls_pki_types::{CertificateDer, ServerName, TrustAnchor, UnixTime};
use std::time::Duration;

/// `kSecTrustOptionAllowExpired`.
pub const ALLOW_EXPIRED: u32 = 0x1;
/// `kSecTrustOptionAllowExpiredRoot`.
pub const ALLOW_EXPIRED_ROOT: u32 = 0x8;

/// What has to hold beyond a chain to a trusted root.
#[derive(Clone, Default)]
pub enum Purpose {
    /// The basic X.509 policy: no name and no extended key usage.
    #[default]
    Any,
    /// The SSL policy, for a server's certificate and the name it was reached
    /// by, or for a client's.
    Ssl { server: bool, name: Option<String> },
}

/// `SecTrustSetAnchorCertificates` and `SecTrustSetAnchorCertificatesOnly`.
#[derive(Clone, Default)]
pub struct Anchors {
    pub own: Option<Vec<Vec<u8>>>,
    /// Whether the built-in roots count beside `own`. They do not once `own`
    /// is set, until the caller asks for them back.
    pub built_in_too: bool,
}

#[derive(Clone, Default)]
pub struct Trust {
    pub chain: Vec<Vec<u8>>,
    pub purposes: Vec<Purpose>,
    pub options: u32,
    pub anchors: Anchors,
    pub time: Option<UnixTime>,
}

/// Why a chain is not trusted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Unusable,
    Expired,
    NotYetValid,
    WrongName,
    WrongUsage,
    Untrusted,
}

impl Refusal {
    /// The `OSStatus` `SecTrustEvaluateWithError` puts in its error.
    pub fn status(self) -> i32 {
        match self {
            // `errSecCreateChainFailed`
            Refusal::Unusable => -25318,
            // `errSecCertificateExpired`
            Refusal::Expired => -67818,
            // `errSecCertificateNotValidYet`
            Refusal::NotYetValid => -67819,
            // `errSecHostNameMismatch`
            Refusal::WrongName => -67602,
            // `errSecInvalidExtendedKeyUsage`
            Refusal::WrongUsage => -67609,
            // `errSecNotTrusted`
            Refusal::Untrusted => -67843,
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Refusal::Unusable => {
                "One or more certificates required to validate this certificate cannot be found."
            }
            Refusal::Expired => "An expired certificate was detected.",
            Refusal::NotYetValid => "The certificate is not yet valid.",
            Refusal::WrongName => "Host name mismatch",
            Refusal::WrongUsage => "Invalid Extended Key Usage for policy",
            Refusal::Untrusted => "The certificate is not trusted.",
        }
    }
}

/// `seconds` since 1970, or `None` for a moment before that or no moment.
pub fn at_unix_time(seconds: f64) -> Option<UnixTime> {
    Duration::try_from_secs_f64(seconds)
        .ok()
        .map(UnixTime::since_unix_epoch)
}

/// The extended key usages a purpose accepts.
#[derive(Clone, Copy)]
enum Usage {
    Any,
    ServerAuth,
    ClientAuth,
}

impl webpki::ExtendedKeyUsageValidator for Usage {
    fn validate(&self, iter: webpki::KeyPurposeIdIter<'_, '_>) -> Result<(), webpki::Error> {
        match self {
            Usage::Any => Ok(()),
            Usage::ServerAuth => webpki::KeyUsage::server_auth().validate(iter),
            Usage::ClientAuth => webpki::KeyUsage::client_auth().validate(iter),
        }
    }
}

impl Trust {
    /// Whether the chain, leaf first, is trusted for every purpose.
    pub fn evaluate(&self) -> Result<(), Refusal> {
        let (leaf, rest) = self.chain.split_first().ok_or(Refusal::Unusable)?;
        let leaf = CertificateDer::from(leaf.as_slice());
        let end_entity = webpki::EndEntityCert::try_from(&leaf).map_err(|_| Refusal::Unusable)?;
        let intermediates: Vec<_> = rest
            .iter()
            .map(|der| CertificateDer::from(der.as_slice()))
            .collect();
        let own: Vec<_> = self
            .anchors
            .own
            .iter()
            .flatten()
            .map(|der| CertificateDer::from(der.as_slice()))
            .collect();
        let mut anchors: Vec<TrustAnchor<'_>> = own
            .iter()
            .filter_map(|der| webpki::anchor_from_trusted_cert(der).ok())
            .collect();
        if self.anchors.own.is_none() || self.anchors.built_in_too {
            // FIXME (ACCURACY): the built-in anchors are Mozilla's root program
            // (`webpki-roots`), not the keychain's. The two sets largely agree
            // for public servers; a root only Apple ships is untrusted here.
            anchors.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }

        if self.purposes.is_empty() {
            return self.reaches_an_anchor(&end_entity, &anchors, &intermediates, Usage::Any);
        }
        for purpose in &self.purposes {
            let usage = match purpose {
                Purpose::Any => Usage::Any,
                Purpose::Ssl { server: true, .. } => Usage::ServerAuth,
                Purpose::Ssl { server: false, .. } => Usage::ClientAuth,
            };
            self.reaches_an_anchor(&end_entity, &anchors, &intermediates, usage)?;
            if let Purpose::Ssl {
                name: Some(name), ..
            } = purpose
            {
                let name = ServerName::try_from(name.as_str()).map_err(|_| Refusal::WrongName)?;
                end_entity
                    .verify_is_valid_for_subject_name(&name)
                    .map_err(|_| Refusal::WrongName)?;
            }
        }
        Ok(())
    }

    fn reaches_an_anchor(
        &self,
        end_entity: &webpki::EndEntityCert<'_>,
        anchors: &[TrustAnchor<'_>],
        intermediates: &[CertificateDer<'_>],
        usage: Usage,
    ) -> Result<(), Refusal> {
        let mut time = self.time.unwrap_or_else(UnixTime::now);
        // An allowed expiry is honoured by asking again at the moment the
        // expired certificate was last valid - a few times, since each step
        // back can land before another certificate's start.
        for _ in 0..4 {
            let verified = end_entity.verify_for_usage(
                webpki::ALL_VERIFICATION_ALGS,
                anchors,
                intermediates,
                time,
                usage,
                None,
                None,
            );
            match verified {
                Ok(_) => return Ok(()),
                Err(webpki::Error::CertExpired { not_after, .. })
                    if self.options & (ALLOW_EXPIRED | ALLOW_EXPIRED_ROOT) != 0 =>
                {
                    time = not_after;
                }
                Err(error) => return Err(refusal(&error)),
            }
        }
        Err(Refusal::Expired)
    }
}

fn refusal(error: &webpki::Error) -> Refusal {
    use webpki::Error;
    match error {
        Error::CertExpired { .. } => Refusal::Expired,
        Error::CertNotValidYet { .. } => Refusal::NotYetValid,
        Error::RequiredEkuNotFoundContext(_) | Error::EmptyEkuExtension => Refusal::WrongUsage,
        _ => Refusal::Untrusted,
    }
}

/// The subject's common name, as `SecCertificateCopySubjectSummary` prefers it.
pub fn common_name(certificate: &[u8]) -> Option<String> {
    /// `id-at-commonName`, 2.5.4.3, as an encoded object identifier.
    const COMMON_NAME: [u8; 5] = [0x06, 0x03, 0x55, 0x04, 0x03];
    /// `BMPString`, the one string type here that is not a byte per character.
    const BMP_STRING: u8 = 0x1e;

    let der = CertificateDer::from(certificate);
    let end_entity = webpki::EndEntityCert::try_from(&der).ok()?;
    let subject = end_entity.subject();
    let at = subject
        .windows(COMMON_NAME.len())
        .position(|window| window == COMMON_NAME)?;
    let (&[tag, length], rest) = subject[at + COMMON_NAME.len()..].split_first_chunk::<2>()?;
    // A name of 128 bytes or more spells its length over several bytes, and
    // X.520 allows 64 characters.
    let text = rest.get(..usize::from(length)).filter(|_| length < 0x80)?;
    if tag == BMP_STRING {
        let units: Vec<u16> = text
            .chunks_exact(2)
            .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
            .collect();
        return String::from_utf16(&units).ok();
    }
    String::from_utf8(text.to_vec()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: &[u8] = include_bytes!("testdata/root.der");
    /// `CN=server_leaf`, for `localhost` and 127.0.0.1, signed by [`ROOT`].
    const SERVER: &[u8] = include_bytes!("testdata/server_leaf.der");
    /// `CN=client_leaf`, for `localhost`, signed by [`ROOT`].
    const CLIENT: &[u8] = include_bytes!("testdata/client_leaf.der");

    fn ssl(server: bool, name: &str) -> Vec<Purpose> {
        vec![Purpose::Ssl {
            server,
            name: Some(name.to_string()),
        }]
    }

    fn trust(leaf: &[u8], purposes: Vec<Purpose>) -> Trust {
        Trust {
            chain: vec![leaf.to_vec()],
            purposes,
            anchors: Anchors {
                own: Some(vec![ROOT.to_vec()]),
                built_in_too: false,
            },
            ..Trust::default()
        }
    }

    #[test]
    fn a_server_is_trusted_only_under_its_own_names() {
        for name in ["localhost", "127.0.0.1"] {
            assert_eq!(trust(SERVER, ssl(true, name)).evaluate(), Ok(()), "{name}");
        }
        for name in ["example.com", "127.0.0.2", "", "not a name"] {
            assert_eq!(
                trust(SERVER, ssl(true, name)).evaluate(),
                Err(Refusal::WrongName),
                "{name}"
            );
        }
    }

    #[test]
    fn a_certificate_is_trusted_only_for_its_own_side() {
        assert_eq!(
            trust(CLIENT, ssl(true, "localhost")).evaluate(),
            Err(Refusal::WrongUsage)
        );
        assert_eq!(trust(CLIENT, ssl(false, "localhost")).evaluate(), Ok(()));
        assert_eq!(trust(CLIENT, vec![Purpose::Any]).evaluate(), Ok(()));
    }

    #[test]
    fn every_policy_has_to_hold() {
        let mut purposes = ssl(true, "localhost");
        purposes.extend(ssl(true, "example.com"));
        assert_eq!(trust(SERVER, purposes).evaluate(), Err(Refusal::WrongName));
    }

    #[test]
    fn a_root_nobody_named_is_not_trusted() {
        for anchors in [
            Anchors::default(),
            Anchors {
                own: Some(Vec::new()),
                built_in_too: false,
            },
            Anchors {
                own: Some(Vec::new()),
                built_in_too: true,
            },
        ] {
            let trust = Trust {
                anchors,
                ..trust(SERVER, ssl(true, "localhost"))
            };
            assert_eq!(trust.evaluate(), Err(Refusal::Untrusted));
        }
    }

    #[test]
    fn a_chain_is_judged_at_the_date_asked_for() {
        let mut early = trust(SERVER, ssl(true, "localhost"));
        early.time = at_unix_time(1_000_000_000.0);
        assert_eq!(early.evaluate(), Err(Refusal::NotYetValid));

        let mut late = trust(SERVER, ssl(true, "localhost"));
        late.time = at_unix_time(8_000_000_000.0);
        assert_eq!(late.evaluate(), Err(Refusal::Expired));
        late.options = ALLOW_EXPIRED;
        assert_eq!(late.evaluate(), Ok(()));
        late.purposes = ssl(true, "example.com");
        assert_eq!(late.evaluate(), Err(Refusal::WrongName));

        assert!(at_unix_time(-1.0).is_none());
        assert!(at_unix_time(f64::NAN).is_none());
    }

    #[test]
    fn nothing_is_not_a_chain() {
        assert_eq!(Trust::default().evaluate(), Err(Refusal::Unusable));
        assert_eq!(
            trust(b"not a certificate", vec![Purpose::Any]).evaluate(),
            Err(Refusal::Unusable)
        );
    }

    #[test]
    fn the_summary_is_the_common_name() {
        assert_eq!(common_name(SERVER).as_deref(), Some("server_leaf"));
        assert_eq!(common_name(ROOT).as_deref(), Some("rosemary test root"));
        assert_eq!(common_name(b"not a certificate"), None);
    }
}
