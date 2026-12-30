// Copyright (c) 2023 -      bosonnetwork.io
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

use boson::{
    CryptoIdentity, Id, Identity,
    did::{Credential, DIDUrl, constants, w3c::VerifiableCredential as VC},
};
use serde_json::Value;
use std::collections::HashMap;
use std::time::{Duration, SystemTime};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_simple_vc() {
        let identity = CryptoIdentity::new();
        let rc = VC::builder(identity.clone())
            .with_id("test")
            .unwrap()
            .with_types(
                "Passport",
                vec!["https://example.com/credentials/passport/v1"],
            )
            .unwrap()
            .with_claim("name", "John Doe")
            .with_claim("passport", "123456789")
            .build();

        assert!(rc.is_ok());
        let vc = rc.unwrap();

        let canonical_id = DIDUrl::new(identity.id(), None, None, Some("test"));

        assert_eq!(vc.id(), canonical_id.to_string());
        assert_eq!(vc.types().len(), 2);

        let mut types = vc.types().into_iter().collect::<Vec<_>>();
        types.sort();
        let mut expected = vec![constants::DEFAULT_VC_TYPE, "Passport"];
        expected.sort();
        assert_eq!(types, expected);

        let mut ctxts = vc
            .contexts()
            .iter()
            .map(|v| v.to_string())
            .collect::<Vec<_>>();
        ctxts.sort();
        assert_eq!(ctxts.len(), 4);

        let mut expected = vec![
            constants::W3C_VC_CONTEXT,
            constants::BOSON_VC_CONTEXT,
            constants::W3C_ED25519_CONTEXT,
            "https://example.com/credentials/passport/v1",
        ];
        expected.sort();
        assert_eq!(ctxts, expected);

        assert_eq!(vc.issuer(), identity.id());
        assert_eq!(vc.subject().id(), identity.id());

        let claims: HashMap<&str, String> = vc.subject().claims();
        assert_eq!(claims.len(), 2);
        assert_eq!(claims.get("name").unwrap(), "John Doe");
        assert_eq!(claims.get("passport").unwrap(), "123456789");

        assert!(vc.self_issued());
        assert!(vc.is_valid());
        assert!(vc.is_genuine());
        assert!(vc.validate().is_ok());

        let json = serde_json::to_string(&vc).unwrap();
        //println!("VC json: {}", json);
        let rc = serde_json::from_str::<VC>(&json);
        assert!(rc.is_ok());
        let vc_new = rc.unwrap();
        assert_eq!(vc, vc_new);
        assert!(vc_new.is_genuine());

        let rc = json.parse::<VC>();
        assert!(rc.is_ok());
        let vc_new = rc.unwrap();
        assert_eq!(vc, vc_new);

        let rc = VC::try_from(json.as_str());
        assert!(rc.is_ok());
        let vc_new = rc.unwrap();
        assert_eq!(vc, vc_new);

        let cbor = boson::cbor::to_vec(&vc).unwrap();
        //println!("VC cbor: {:?}", cbor);
        let rc = boson::cbor::from_slice::<VC>(&cbor);
        assert!(rc.is_ok());
        let vc_new = rc.unwrap();
        assert_eq!(vc, vc_new);
        assert!(vc_new.is_genuine());

        let cred = vc.to_boson_credential();
        //println!("Credential: {}", cred);
        let vc_new = VC::from(&cred);
        assert_eq!(vc, vc_new);
        assert!(vc_new.is_genuine());

        let cred_parsed: Credential =
            boson::cbor::from_slice(&boson::cbor::to_vec(&cred).unwrap()).unwrap();
        assert!(cred_parsed.is_genuine());
        assert!(cred_parsed.vc().is_none());
        let vc_from_parsed = VC::from(&cred_parsed);
        assert!(vc_from_parsed.is_genuine());
    }

    #[test]
    fn test_complex_vc() {
        let identity = CryptoIdentity::new();
        let subject = Id::random();
        let day: u64 = 24 * 60 * 60;

        println!("Identity: {}", identity.id());
        println!("Subject: {}", subject);

        let rc = VC::builder(identity.clone())
			.with_id("fullProfile").unwrap()
			.with_type("Profile", "https://example.com/credentials/profile/v1").unwrap()
			.with_type("Passport", "https://example.com/credentials/passport/v1").unwrap()
			.with_type("Email", "https://example.com/credentials/email/v1").unwrap()
			.with_name("John Doe's Profile")
			.with_description("This is a test profile")
			.with_subject(subject)
			.with_valid_from(SystemTime::now() - Duration::from_secs(day))
			.with_valid_until(SystemTime::now() + Duration::from_secs(day * 30))
			.with_claim("name", "John Doe")
			.with_claim("avatar", "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAUAAAAFCAYAAACNbyblAAAAHElEQVQI12P4//8/w38GIAXDIBKE0DHxgljNBAAO9TXL0Y4OHwAAAABJRU5ErkJggg==")
			.with_claim("email", "cV9dX@example.com")
			.with_claim("passport", "123456789")
			.with_claim("phone", "+1-123-456-7890")
			.with_claim("address", "123 Main St, Anytown, USA")
			.with_claim("city", "Anytown")
			.with_claim("state", "CA")
			.with_claim("zip", "12345")
			.with_claim("country", "USA")
			.with_claim("credit", 9600)
			.build();

        assert!(rc.is_ok());
        let vc = rc.unwrap();

        let _canonical_id = DIDUrl::new(identity.id(), None, None, Some("fullProfile"));

        // TODO: assert_eq!(vc.id(), canonical_id.to_string());

        let mut types = vc.types();
        types.sort();
        assert_eq!(types.len(), 4);

        let mut expected = vec![constants::DEFAULT_VC_TYPE, "Profile", "Passport", "Email"];
        expected.sort();
        assert_eq!(types, expected);

        let mut ctxts = vc.contexts();
        ctxts.sort();
        assert_eq!(ctxts.len(), 6);

        let mut expected = vec![
            constants::W3C_VC_CONTEXT,
            constants::BOSON_VC_CONTEXT,
            constants::W3C_ED25519_CONTEXT,
            "https://example.com/credentials/profile/v1",
            "https://example.com/credentials/passport/v1",
            "https://example.com/credentials/email/v1",
        ];
        expected.sort();
        assert_eq!(ctxts, expected);

        assert_eq!(vc.name(), Some("John Doe's Profile"));
        assert_eq!(vc.description(), Some("This is a test profile"));

        assert_eq!(identity.id(), vc.issuer());
        assert_eq!(&subject, vc.subject().id());

        let subject = vc.subject();
        assert_eq!(subject.claims::<String>().len(), 10);
        assert_eq!(subject.claims::<i64>().len(), 1);

        assert_eq!(
            subject.claim::<String>("name"),
            Some("John Doe".to_string())
        );
        assert_eq!(subject.claim::<String>("avatar"), Some("data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAUAAAAFCAYAAACNbyblAAAAHElEQVQI12P4//8/w38GIAXDIBKE0DHxgljNBAAO9TXL0Y4OHwAAAABJRU5ErkJggg==".to_string()));
        assert_eq!(
            subject.claim::<String>("email"),
            Some("cV9dX@example.com".to_string())
        );
        assert_eq!(
            subject.claim::<String>("passport"),
            Some("123456789".to_string())
        );
        assert_eq!(
            subject.claim::<String>("phone"),
            Some("+1-123-456-7890".to_string())
        );
        assert_eq!(
            subject.claim::<String>("address"),
            Some("123 Main St, Anytown, USA".to_string())
        );
        assert_eq!(subject.claim::<String>("city"), Some("Anytown".to_string()));
        assert_eq!(subject.claim::<String>("state"), Some("CA".to_string()));
        assert_eq!(subject.claim::<String>("zip"), Some("12345".to_string()));
        assert_eq!(subject.claim::<String>("country"), Some("USA".to_string()));
        assert_eq!(subject.claim::<i64>("credit"), Some(9600));

        assert!(!vc.self_issued());
        assert!(vc.is_valid());
        assert!(vc.is_genuine());
        assert!(vc.validate().is_ok());

        let json = serde_json::to_string(&vc).unwrap();
        //println!("VC json: {}", json);
        let rc = serde_json::from_str::<VC>(&json);
        assert!(rc.is_ok());
        let vc_new = rc.unwrap();
        assert_eq!(vc, vc_new);
        assert!(vc_new.is_genuine());

        let rc = json.parse::<VC>();
        assert!(rc.is_ok());
        let vc_new = rc.unwrap();
        assert_eq!(vc, vc_new);

        let rc = VC::try_from(json.as_str());
        assert!(rc.is_ok());
        let vc_new = rc.unwrap();
        assert_eq!(vc, vc_new);

        let cbor = boson::cbor::to_vec(&vc).unwrap();
        //println!("VC cbor: {:?}", cbor);
        let rc = boson::cbor::from_slice::<VC>(&cbor);
        assert!(rc.is_ok());
        let vc_new = rc.unwrap();
        assert_eq!(vc, vc_new);
        assert!(vc_new.is_genuine());

        let bcv = vc.to_boson_credential();
        let vc_new = VC::from(&bcv);
        assert_eq!(vc, vc_new);

        let vc_new = bcv.vc();
        assert!(vc_new.is_some());
        let vc_new = vc_new.unwrap().clone();
        assert_eq!(vc, vc_new);

        assert!(!bcv.self_issued());
        assert!(bcv.is_genuine());
        assert!(bcv.is_valid());
        assert!(bcv.validate().is_ok());

        let bcv_parsed: Credential =
            serde_json::from_str(&serde_json::to_string(&bcv).unwrap()).unwrap();
        assert!(bcv_parsed.is_genuine());
        assert!(bcv_parsed.vc().is_none());
        let vc_from_parsed = VC::from(&bcv_parsed);
        assert!(vc_from_parsed.is_genuine());
    }

    #[test]
    fn test_canonical_json_claims_round_trip_for_w3c_and_compact() {
        let issuer = CryptoIdentity::new();

        let vc = VC::builder(issuer.clone())
            .with_id("canonical")
            .unwrap()
            .with_type("Canonical", "https://example.com/credentials/canonical/v1")
            .unwrap()
            .with_claim("cafe\u{0301}", "Cafe\u{0301}")
            .with_claim("verified", true)
            .with_claim("score", 100i64)
            .with_claim("tags", vec!["one", "two"])
            .build()
            .unwrap();

        assert!(vc.is_genuine());

        let assert_vc_claims = |v: &VC| {
            let subject = v.subject();
            assert_eq!(
                subject.claim::<String>("caf\u{00e9}").as_deref(),
                Some("Caf\u{00e9}")
            );
            assert_eq!(subject.claim::<bool>("verified"), Some(true));
            assert_eq!(subject.claim::<i64>("score"), Some(100));
            assert_eq!(
                subject.claim::<Vec<String>>("tags"),
                Some(vec!["one".to_string(), "two".to_string()])
            );
        };

        assert_vc_claims(&vc);

        let vc_json: VC = serde_json::from_str(&serde_json::to_string(&vc).unwrap()).unwrap();
        assert_eq!(vc, vc_json);
        assert!(vc_json.is_genuine());
        assert_vc_claims(&vc_json);

        let vc_cbor: VC = boson::cbor::from_slice(&boson::cbor::to_vec(&vc).unwrap()).unwrap();
        assert_eq!(vc, vc_cbor);
        assert!(vc_cbor.is_genuine());
        assert_vc_claims(&vc_cbor);

        let cred = vc.to_boson_credential();
        assert!(cred.is_genuine());

        let cred_json: Credential =
            serde_json::from_str(&serde_json::to_string(&cred).unwrap()).unwrap();
        assert!(cred_json.is_genuine());
        assert!(cred_json.vc().is_none());
        let vc_from_json_cred = VC::from(&cred_json);
        assert!(vc_from_json_cred.is_genuine());
        assert_vc_claims(&vc_from_json_cred);

        let cred_cbor: Credential =
            boson::cbor::from_slice(&boson::cbor::to_vec(&cred).unwrap()).unwrap();
        assert!(cred_cbor.is_genuine());
        assert!(cred_cbor.vc().is_none());
        let vc_from_cbor_cred = VC::from(&cred_cbor);
        assert!(vc_from_cbor_cred.is_genuine());
        assert_vc_claims(&vc_from_cbor_cred);

        assert!(
            VC::builder(issuer.clone())
                .with_id("bad")
                .unwrap()
                .with_type("Bad", "")
                .unwrap()
                .with_claim("ratio", 0.5f64)
                .build()
                .is_err()
        );
        assert!(
            VC::builder(issuer)
                .with_id("bad")
                .unwrap()
                .with_type("Bad", "")
                .unwrap()
                .with_claim("null", Value::Null)
                .build()
                .is_err()
        );
    }
}
