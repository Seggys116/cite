use cite_client::dns::{DnsClient, ProviderKind};

// hits the real provider endpoints with a made-up credential to see how a refusal reads
#[tokio::test]
#[ignore = "talks to the public internet"]
async fn real_providers_refuse_a_made_up_credential_with_readable_text() {
    for (kind, credential) in [
        (
            ProviderKind::Cloudflare,
            "abcdefghijklmnopqrstuvwxyz0123456789ABCD",
        ),
        (
            ProviderKind::Hetzner,
            "abcdefghijklmnopqrstuvwxyz0123456789ABCD",
        ),
        (
            ProviderKind::DigitalOcean,
            "dop_v1_abcdefghijklmnopqrstuvwxyz0123456789",
        ),
        (ProviderKind::Porkbun, "pk1_aaaaaaaaaaaa:sk1_bbbbbbbbbbbb"),
    ] {
        let client = DnsClient::new(kind, credential).expect("client");
        let err = client
            .verify()
            .await
            .expect_err("a made-up credential must fail");
        let text = err.to_string();
        eprintln!("{}: {text}", kind.label());
        assert!(text.starts_with(kind.label()), "{text}");
        assert!(!text.contains(credential), "{text}");
        assert!(text.len() < 400, "{text}");
    }
}
