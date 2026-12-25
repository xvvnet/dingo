//! Where rule-set and GEOIP/ASN/GeoSite downloads come from (`meow_config::resource_source`).
//!
//! The source is process-wide. Hosts configure it before starting or reloading an engine and
//! again when the preference or login token changes; the next download uses it. Hosts clear it
//! when the tunnel session ends.

pub use meow_config::resource_source::{clear, configure, is_configured};

use crate::config::sanitize_error_message;

/// Add recorded geodata download failures to a config error, which otherwise only says that
/// the database file is missing.
pub(crate) fn explain<T, E: std::fmt::Display>(result: Result<T, E>) -> Result<T, String> {
    let failures = meow_config::resource_source::take_geodata_failures();
    result.map_err(|error| {
        let error = sanitize_error_message(&error.to_string());
        if failures.is_empty() {
            error
        } else {
            sanitize_error_message(&format!("{} ({error})", failures.join("; ")))
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EngineCore;
    use crate::config::sanitize_dingo_yaml;
    use meow_config::GeodataEgress;
    use meow_config::geodata::download_and_replace;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    type Requests = Arc<Mutex<Vec<String>>>;

    /// Answers every request with `reply(path)` and records the request heads.
    async fn serve(reply: impl Fn(&str) -> String + Send + 'static) -> (String, Requests) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let seen = Requests::default();
        let log = Arc::clone(&seen);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    match stream.read_u8().await {
                        Ok(byte) => head.push(byte),
                        Err(_) => break,
                    }
                }
                let head = String::from_utf8(head).unwrap();
                let path = head.split(' ').nth(1).unwrap_or_default().to_owned();
                log.lock().unwrap().push(head);
                let _ = stream.write_all(reply(&path).as_bytes()).await;
            }
        });
        (base, seen)
    }

    fn ok(body: &str) -> String {
        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len())
    }

    fn redirect(to: &str) -> String {
        format!("HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\n\r\n")
    }

    async fn download(url: &str) -> Result<String, String> {
        let dir = std::env::temp_dir().join(format!("dingo-resource-{}", uuid::Uuid::new_v4()));
        let dest = dir.join("file");
        // The egress the config would pick must have no effect.
        let result = download_and_replace(url, &dest, &GeodataEgress::Rejected("REJECT")).await;
        let body = std::fs::read_to_string(&dest).unwrap_or_default();
        let _ = std::fs::remove_dir_all(&dir);
        result.map(|()| body).map_err(|e| format!("{e:#}"))
    }

    const RESOURCE: &str = "https://rules.example/a%20b.mrs?key=origin-secret&x=1#part";

    // The source is process-wide, so one test walks through every case in order.
    #[tokio::test(flavor = "multi_thread")]
    async fn downloads_follow_the_current_source_only() {
        let _guard = crate::test_util::ENGINE_TEST_LOCK.lock().await;
        crate::test_util::test_home();
        clear();
        let err = download(RESOURCE).await.unwrap_err();
        assert!(err.contains("no engine resource source"), "{err}");

        // Dingo: exact request, token to the instance only.
        let (server, seen) = serve(|_| ok("payload")).await;
        configure("dingo", Some(&format!("{server}/base/")), Some("token-1")).unwrap();
        assert_eq!(download(RESOURCE).await.unwrap(), "payload");
        let head = seen.lock().unwrap().pop().unwrap();
        assert!(
            head.starts_with(
                "GET /base/v1/resources/proxy?url=https%3A%2F%2Frules.example%2Fa%2520b.mrs\
                 %3Fkey%3Dorigin-secret%26x%3D1 HTTP/1.1\r\n"
            ),
            "{head}"
        );
        assert!(head.contains("\r\nAuthorization: Bearer token-1\r\n"), "{head}");

        // Dingo: a plain HTTP resource is refused before anything is sent.
        let err = download("http://rules.example/list?key=origin-secret").await.unwrap_err();
        assert!(err.contains("only https can be proxied"), "{err}");
        assert!(err.contains("rules.example") && !err.contains("secret"), "{err}");
        assert!(seen.lock().unwrap().is_empty());

        // Dingo: failures and redirects are final, and say nothing secret.
        let (other, other_seen) = serve(|_| ok("leak")).await;
        for (reply, expected) in [
            (redirect(&other), "redirect"),
            ("HTTP/1.1 502 Bad\r\nContent-Length: 7\r\n\r\ntoken-1".into(), "HTTP 502"),
            ("HTTP/1.1 504 Late\r\n\r\n".into(), "HTTP 504 (resource timed out)"),
        ] {
            let (server, _) = serve(move |_| reply.clone()).await;
            configure("dingo", Some(&server), Some("token-1")).unwrap();
            let err = download(RESOURCE).await.unwrap_err();
            assert!(err.contains(expected), "{err}");
            assert!(!err.contains("token-1") && !err.contains("secret"), "{err}");
        }
        assert!(other_seen.lock().unwrap().is_empty());

        // A config that needs a missing database reports why it could not be downloaded.
        let (server, _) = serve(|_| "HTTP/1.1 502 Bad\r\n\r\n".into()).await;
        for rule in ["GEOIP,CN,DIRECT", "GEOSITE,cn,DIRECT", "IP-ASN,64500,DIRECT"] {
            configure("dingo", Some(&server), Some("token-1")).unwrap();
            let mut config = sanitize_dingo_yaml("mode: rule\n").unwrap();
            config.raw.rules = Some(vec![rule.to_owned()]);
            match EngineCore::build_and_start(config, false).await {
                Ok(core) => {
                    println!("{rule}: started");
                    core.begin_shutdown();
                }
                Err(err) => {
                    println!("{rule}: {err}");
                    assert!(err.contains("HTTP 502") && !err.contains("token-1"), "{err}");
                }
            }
        }

        // Invalid input drops the previous token.
        for (source, url, token) in [
            ("dingo", Some("http://dingo.example"), Some("token-1")),
            ("dingo", Some("https://user:pw@dingo.example"), Some("token-1")),
            ("dingo", Some("https://dingo.example"), Some("bad\r\ntoken")),
            ("dingo", Some("https://dingo.example"), None),
            ("other", None, None),
        ] {
            configure("direct", None, None).unwrap();
            let err = configure(source, url, token).unwrap_err();
            assert!(!err.contains("token-1") && !err.contains("pw"), "{err}");
            let err = download(RESOURCE).await.unwrap_err();
            assert!(err.contains("no engine resource source"), "{err}");
        }

        // Providers: custom headers go to a direct origin only, not across origins, and a
        // loaded provider's refresh uses the source of that moment.
        let to = other.clone();
        let (origin, origin_seen) = serve(move |path| match path {
            "/moved" => redirect(&format!("{to}/list")),
            _ => ok("example.com\n"),
        })
        .await;
        other_seen.lock().unwrap().clear();
        let mut config = sanitize_dingo_yaml(
            r#"
mode: rule
dns: {enable: true, enhanced-mode: fake-ip, fake-ip-range: 28.0.0.0/8, nameserver: [119.29.29.29]}
proxies:
  - {name: dead, type: socks5, server: 192.0.2.1, port: 9}
rule-providers:
  list:
    type: http
    behavior: domain
    format: text
    url: https://rules.example/list
    proxy: dead
    header: {X-Key: [origin-secret]}
rules: ["RULE-SET,list,DIRECT", "MATCH,dead"]
"#,
        )
        .unwrap();
        config.raw.rule_providers.as_mut().unwrap().get_mut("list").unwrap().url =
            Some(format!("{origin}/moved"));
        configure("direct", None, None).unwrap();
        let core = EngineCore::build_and_start(config, false).await.unwrap();
        let provider = Arc::clone(&core.rule_providers.read()["list"]);
        assert_eq!(provider.rule_count(), 1);
        assert!(origin_seen.lock().unwrap()[0].contains("\r\nX-Key: origin-secret\r\n"));
        let hop = other_seen.lock().unwrap().pop().unwrap();
        assert!(!hop.contains("X-Key") && !hop.contains("Authorization"), "{hop}");

        origin_seen.lock().unwrap().clear();
        let (server, seen) = serve(|_| ok("a.example\nb.example\n")).await;
        configure("dingo", Some(&server), Some("token-2")).unwrap();
        let err = format!("{:#}", provider.refresh().await.unwrap_err());
        assert!(err.contains("only https can be proxied"), "{err}");
        assert!(seen.lock().unwrap().is_empty() && origin_seen.lock().unwrap().is_empty());
        core.begin_shutdown();

        // The same refresh with an https provider goes to the instance, without its headers.
        let config = sanitize_dingo_yaml(
            r#"
mode: rule
dns: {enable: true, enhanced-mode: fake-ip, fake-ip-range: 28.0.0.0/8, nameserver: [119.29.29.29]}
proxies:
  - {name: dead, type: socks5, server: 192.0.2.1, port: 9}
rule-providers:
  list:
    type: http
    behavior: domain
    format: text
    url: https://rules.example/list
    header: {X-Key: [origin-secret]}
rules: ["RULE-SET,list,DIRECT", "MATCH,dead"]
"#,
        )
        .unwrap();
        let core = EngineCore::build_and_start(config, false).await.unwrap();
        let provider = Arc::clone(&core.rule_providers.read()["list"]);
        assert_eq!(provider.rule_count(), 2);
        configure("dingo", Some(&server), Some("token-3")).unwrap();
        provider.refresh().await.unwrap();
        {
            let seen = seen.lock().unwrap();
            assert!(seen[0].contains("Bearer token-2\r\n") && seen[1].contains("Bearer token-3\r\n"));
            assert!(seen.iter().all(|head| !head.contains("X-Key")));
        }
        core.begin_shutdown();
        meow_common::clear_host_resolver();
        clear();
    }

    #[test]
    fn explain_puts_the_download_failure_first() {
        assert_eq!(explain::<(), _>(Err("missing\ndatabase")).unwrap_err(), "missing database");
    }
}
