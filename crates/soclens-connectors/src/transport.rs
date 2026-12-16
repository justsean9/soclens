//! Shared pure-Rust async HTTP/JSON transport and in-memory mock transport (zero sockets).

use crate::http_client::{
    build_http_client_with_options_pinned_no_proxy, build_ssrf_pinned_client_with_options,
    is_disallowed_metadata_domain, is_disallowed_metadata_ip, is_loopback_host, read_bounded_text,
    validate_outbound_url_with_loopback, HttpClientOptions, MAX_ERROR_BODY_BYTES,
    MAX_PAYLOAD_BYTES,
};
use crate::ConnectorError;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use soclens_core::redaction::redact_secrets;
use std::{
    collections::HashMap,
    future::Future,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Arc,
};
use url::Host;

pub type TransportResult = Result<TransportResponse, ConnectorError>;
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpMethod {
    #[default]
    Get,
    Post,
    Put,
    Patch,
    Delete,
}

impl HttpMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum TransportBody {
    Json(Value),
    Form(Vec<(String, String)>),
    Text(String),
}

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct TransportRequest {
    pub method: HttpMethod,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub query: Vec<(String, String)>,
    pub body: Option<TransportBody>,
}

impl TransportRequest {
    pub fn new(method: HttpMethod, url: impl Into<String>) -> Self {
        Self {
            method,
            url: url.into(),
            ..Self::default()
        }
    }
    pub fn get(url: impl Into<String>) -> Self {
        Self::new(HttpMethod::Get, url)
    }
    pub fn post(url: impl Into<String>) -> Self {
        Self::new(HttpMethod::Post, url)
    }
    pub fn header(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        self.headers.push((k.into(), v.into()));
        self
    }
    pub fn header_value(&self, name: &str) -> Option<&str> {
        let eq = |(k, _): &&(String, String)| k.eq_ignore_ascii_case(name);
        self.headers.iter().find(eq).map(|(_, v)| v.as_str())
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportResponse {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: String,
}

impl TransportResponse {
    pub fn new(status: u16, body: impl Into<String>) -> Self {
        Self {
            status,
            body: body.into(),
            ..Self::default()
        }
    }
    pub fn json(&self) -> Result<Value, ConnectorError> {
        serde_json::from_str(&self.body)
            .map_err(|e| ConnectorError::Http(redact_secrets(&format!("Invalid JSON: {e}"))))
    }
    pub fn ensure_success(self) -> TransportResult {
        let s = self.status;
        match s {
            300..=399 => Err(ConnectorError::GuardBlocked(format!("Redirect ({s})."))),
            400.. => {
                let detail = redact_secrets(&self.body);
                Err(ConnectorError::Upstream { status: s, detail })
            }
            _ => Ok(self),
        }
    }
}

pub trait HttpJsonTransport: Send + Sync {
    fn execute<'a>(&'a self, req: TransportRequest) -> BoxFuture<'a, TransportResult>;
}

impl<T: HttpJsonTransport + ?Sized> HttpJsonTransport for Arc<T> {
    fn execute<'a>(&'a self, req: TransportRequest) -> BoxFuture<'a, TransportResult> {
        (**self).execute(req)
    }
}

#[derive(Debug, Clone)]
pub struct ReqwestTransport {
    pub verify_ssl: bool,
    pub ca_bundle: Option<String>,
    pub https_proxy: Option<String>,
    pub timeout_secs: u64,
    pub allow_loopback_http: bool,
}

impl Default for ReqwestTransport {
    fn default() -> Self {
        Self {
            verify_ssl: true,
            ca_bundle: None,
            https_proxy: None,
            timeout_secs: 30,
            allow_loopback_http: true,
        }
    }
}

fn build_validated_headers(headers: &[(String, String)]) -> Result<HeaderMap, ConnectorError> {
    const BANNED: &str =
        "host,content-length,transfer-encoding,proxy-authorization,connection,upgrade,te,trailer";
    let guard = ConnectorError::GuardBlocked;
    let mut hmap = HeaderMap::new();
    for (name, val) in headers {
        let k = name.trim();
        if BANNED.split(',').any(|b| b.eq_ignore_ascii_case(k)) {
            return Err(guard(format!("Header '{k}' is forbidden.")));
        }
        let bad = || guard(format!("Invalid outbound header '{k}'."));
        let hn = HeaderName::from_bytes(k.as_bytes()).map_err(|_| bad())?;
        hmap.append(hn, HeaderValue::from_str(val).map_err(|_| bad())?);
    }
    Ok(hmap)
}

async fn execute_with_client(
    client: reqwest::Client,
    url: url::Url,
    hmap: HeaderMap,
    req: TransportRequest,
) -> TransportResult {
    let http = |e: String| ConnectorError::Http(redact_secrets(&e));
    let s = req.method.as_str();
    let m = s.parse().map_err(|_| http("Bad method".into()))?;
    let mut rb = client.request(m, url).headers(hmap);
    if !req.query.is_empty() {
        rb = rb.query(&req.query);
    }
    let rb = match req.body {
        Some(TransportBody::Json(v)) => rb.json(&v),
        Some(TransportBody::Form(p)) => rb.form(&p),
        Some(TransportBody::Text(t)) => rb.body(t),
        None => rb,
    };
    let res = rb.send().await.map_err(|e| http(e.to_string()))?;
    let status = res.status().as_u16();
    let mut out = TransportResponse::new(status, String::new());
    let pair = |(k, v): (&HeaderName, &HeaderValue)| {
        Some((k.as_str().to_ascii_lowercase(), v.to_str().ok()?.to_owned()))
    };
    out.headers = res.headers().iter().filter_map(pair).collect();
    out.body = if status >= 400 {
        let raw = read_bounded_text(res, MAX_ERROR_BODY_BYTES).await;
        redact_secrets(&raw.unwrap_or_else(|_| "(error body exceeded 64 KiB cap)".into()))
    } else {
        read_bounded_text(res, MAX_PAYLOAD_BYTES).await?
    };
    Ok(out)
}

pub(crate) fn resolve_reqwest_proxy_and_no_proxy(
    https_proxy: Option<&str>,
    is_loopback: bool,
) -> (Option<&str>, bool) {
    if is_loopback {
        return (None, true);
    }
    match https_proxy.map(str::trim).filter(|s| !s.is_empty()) {
        Some(p) => (Some(p), false),
        None => (None, true),
    }
}

impl ReqwestTransport {
    async fn execute_with_resolver<F, Fut>(
        &self,
        req: TransportRequest,
        lookup_fn: F,
    ) -> TransportResult
    where
        F: FnOnce(String, u16) -> Fut,
        Fut: Future<Output = std::io::Result<Vec<SocketAddr>>>,
    {
        let guard = ConnectorError::GuardBlocked;
        let http = |e: String| ConnectorError::Http(redact_secrets(&e));
        if let Some((_, after_scheme)) = req.url.trim().split_once("://") {
            let auth = after_scheme
                .split(['/', '\\', '?', '#'])
                .next()
                .unwrap_or("");
            if auth.contains('@') {
                return Err(guard("URL must not embed credentials.".into()));
            }
        }
        let url = validate_outbound_url_with_loopback(&req.url, self.allow_loopback_http)?;
        if !url.username().is_empty() || url.password().is_some() {
            return Err(guard("URL must not embed credentials.".into()));
        }
        let hmap = build_validated_headers(&req.headers)?;
        let host_str = url.host_str().unwrap_or("");
        let is_loopback = is_loopback_host(host_str);
        let (effective_proxy, no_proxy) =
            resolve_reqwest_proxy_and_no_proxy(self.https_proxy.as_deref(), is_loopback);
        let mut pinned: Option<(String, Vec<SocketAddr>)> = None;
        match url.host() {
            Some(Host::Ipv4(v4)) if is_disallowed_metadata_ip(IpAddr::V4(v4)) => {
                return Err(guard(
                    "URL targets a disallowed metadata or link-local IP.".into(),
                ));
            }
            Some(Host::Ipv6(v6)) if is_disallowed_metadata_ip(IpAddr::V6(v6)) => {
                return Err(guard(
                    "URL targets a disallowed metadata or link-local IP.".into(),
                ));
            }
            Some(Host::Domain(dom)) => {
                if is_disallowed_metadata_domain(dom)
                    || dom
                        .trim_end_matches('.')
                        .parse::<IpAddr>()
                        .is_ok_and(is_disallowed_metadata_ip)
                {
                    return Err(guard(
                        "URL targets a disallowed metadata or link-local host.".into(),
                    ));
                }
                if effective_proxy.is_none() {
                    let port = url.port_or_known_default().unwrap_or(443);
                    let addrs = lookup_fn(dom.to_string(), port)
                        .await
                        .map_err(|e| http(format!("DNS resolution failed for '{dom}': {e}")))?;
                    let bad_meta =
                        addrs.is_empty() || addrs.iter().any(|a| is_disallowed_metadata_ip(a.ip()));
                    let non_loopback_http = url.scheme() == "http"
                        && addrs.iter().any(|a| !a.ip().to_canonical().is_loopback());
                    if bad_meta || non_loopback_http {
                        return Err(guard(format!(
                            "Host '{dom}' resolved to a disallowed or non-loopback HTTP IP."
                        )));
                    }
                    pinned = Some((dom.to_string(), addrs));
                }
            }
            _ => {}
        }
        let pinned_ref = pinned.as_ref().map(|(d, a)| (d.as_str(), a.as_slice()));
        let client = build_http_client_with_options_pinned_no_proxy(
            &HttpClientOptions {
                verify_ssl: self.verify_ssl,
                ca_bundle_path: self.ca_bundle.as_deref(),
                https_proxy: effective_proxy,
                timeout_secs: self.timeout_secs.max(1),
                connect_timeout_secs: self.timeout_secs.clamp(1, 10),
            },
            pinned_ref,
            no_proxy,
        )?;
        execute_with_client(client, url, hmap, req).await
    }
}

impl HttpJsonTransport for ReqwestTransport {
    fn execute<'a>(&'a self, req: TransportRequest) -> BoxFuture<'a, TransportResult> {
        Box::pin(async move {
            self.execute_with_resolver(req, |dom, port| async move {
                tokio::net::lookup_host((dom.as_str(), port))
                    .await
                    .map(|iter| iter.collect())
            })
            .await
        })
    }
}

/// Hardened SSRF-pinned HTTPS transport enforcing strict public-HTTPS URL validation,
/// upfront DNS resolution rejecting all non-public IPs, socket address pinning, TLS >= 1.2,
/// and `redirect::Policy::none()`.
#[derive(Debug, Clone)]
pub struct SsrfPinnedReqwestTransport {
    pub verify_ssl: bool,
    pub ca_bundle: Option<String>,
    pub https_proxy: Option<String>,
    pub timeout_secs: u64,
}

impl Default for SsrfPinnedReqwestTransport {
    fn default() -> Self {
        Self {
            verify_ssl: true,
            ca_bundle: None,
            https_proxy: None,
            timeout_secs: 30,
        }
    }
}

impl HttpJsonTransport for SsrfPinnedReqwestTransport {
    fn execute<'a>(&'a self, req: TransportRequest) -> BoxFuture<'a, TransportResult> {
        Box::pin(async move {
            let hmap = build_validated_headers(&req.headers)?;
            let (client, url) = build_ssrf_pinned_client_with_options(
                &req.url,
                &HttpClientOptions {
                    verify_ssl: self.verify_ssl,
                    ca_bundle_path: self.ca_bundle.as_deref(),
                    https_proxy: self.https_proxy.as_deref(),
                    timeout_secs: self.timeout_secs.max(1),
                    connect_timeout_secs: self.timeout_secs.clamp(1, 10),
                },
            )
            .await?;
            execute_with_client(client, url, hmap, req).await
        })
    }
}

pub mod mock {
    use super::*;
    use std::{collections::VecDeque, sync::Mutex, time::Duration};

    pub const MAX_RECORDED_REQUESTS: usize = 250;
    pub type RecordedRequest = TransportRequest;
    pub type MockHandler = Arc<dyn Fn(&TransportRequest) -> TransportResult + Send + Sync>;

    #[derive(Debug, Clone, Default)]
    pub struct RequestMatcher {
        pub method: Option<HttpMethod>,
        pub url_contains: Option<String>,
    }

    impl RequestMatcher {
        pub fn new(method: HttpMethod, sub: &str) -> Self {
            Self {
                method: Some(method),
                url_contains: Some(sub.into()),
            }
        }
        pub fn matches(&self, req: &TransportRequest) -> bool {
            let (m, s) = (self.method, self.url_contains.as_deref());
            m.is_none_or(|x| x == req.method) && s.is_none_or(|x| req.url.contains(x))
        }
    }

    #[derive(Debug, Clone)]
    pub enum MockResponse {
        Response(TransportResponse),
        Status(u16, String),
        Timeout(String),
        NetworkError(String),
        MalformedJson(String),
        Redirect(u16, String),
    }

    impl MockResponse {
        pub fn json(status: u16, val: Value) -> Self {
            let mut r = TransportResponse::new(status, val.to_string());
            r.headers
                .insert("content-type".into(), "application/json".into());
            Self::Response(r)
        }
        pub fn into_result(self) -> TransportResult {
            let err = |s: String| Err(ConnectorError::Http(redact_secrets(&s)));
            match self {
                Self::Response(r) => Ok(r),
                Self::Status(s, b) => Ok(TransportResponse::new(s, b)),
                Self::Timeout(m) => err(format!("Timeout: {m}")),
                Self::NetworkError(m) => err(m),
                Self::MalformedJson(b) => Ok(TransportResponse::new(200, b)),
                Self::Redirect(s, loc) => {
                    let mut r = TransportResponse::new(s, "");
                    r.headers.insert("location".into(), loc);
                    Ok(r)
                }
            }
        }
    }

    #[derive(Default)]
    pub struct MockTransportState {
        pub rules: VecDeque<(RequestMatcher, MockResponse)>,
        pub handler: Option<MockHandler>,
        pub next_fault: Option<MockResponse>,
        pub latency_ms: u64,
        pub recorded: VecDeque<RecordedRequest>,
    }

    #[derive(Clone, Default)]
    pub struct MockJsonTransport {
        pub state: Arc<Mutex<MockTransportState>>,
    }

    impl MockJsonTransport {
        pub fn new() -> Self {
            Self::default()
        }
        pub fn set_handler(
            &self,
            h: impl Fn(&TransportRequest) -> TransportResult + Send + Sync + 'static,
        ) {
            self.lock().handler = Some(Arc::new(h));
        }
        pub fn enqueue(&self, matcher: RequestMatcher, reply: MockResponse) {
            self.lock().rules.push_back((matcher, reply));
        }
        pub fn inject_fault(&self, fault: MockResponse) {
            self.lock().next_fault = Some(fault);
        }
        pub fn recorded_requests(&self) -> Vec<RecordedRequest> {
            self.lock().recorded.iter().cloned().collect()
        }
        fn lock(&self) -> std::sync::MutexGuard<'_, MockTransportState> {
            self.state.lock().unwrap_or_else(|e| e.into_inner())
        }
    }

    fn redact_pairs(pairs: &[(String, String)], hdr: bool) -> Vec<(String, String)> {
        const HDRS: &str = "authorization,proxy-authorization,x-api-key,x-apikey,x-apikeys,x-rftoken,auth-key,apitoken,x-xdr-auth-id,cookie,set-cookie,x-auth-token,x-vault-token,x-goog-api-key,x-otx-api-key,api-key,key";
        const KW: &str = "token,secret,password,apikey,api-key,auth-key";
        let mut out = Vec::with_capacity(pairs.len());
        for (k, v) in pairs {
            let low = k.trim().to_ascii_lowercase();
            let hit = (hdr && HDRS.split(',').any(|x| x == low))
                || (!hdr && matches!(low.as_str(), "key" | "apikey" | "api_key" | "passwd"))
                || KW.split(',').any(|x| low.contains(x));
            let val = hit
                .then_some("[REDACTED]")
                .map_or_else(|| redact_secrets(v), str::to_owned);
            out.push((k.clone(), val));
        }
        out
    }

    impl HttpJsonTransport for MockJsonTransport {
        fn execute<'a>(&'a self, req: TransportRequest) -> BoxFuture<'a, TransportResult> {
            Box::pin(async move {
                let ms = self.lock().latency_ms;
                if ms > 0 {
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                }
                let (reply, handler) = {
                    let mut st = self.lock();
                    while st.recorded.len() >= MAX_RECORDED_REQUESTS {
                        st.recorded.pop_front();
                    }
                    let mut rec = RecordedRequest::new(req.method, redact_secrets(&req.url));
                    rec.headers = redact_pairs(&req.headers, true);
                    rec.query = redact_pairs(&req.query, false);
                    rec.body = req.body.as_ref().map(|b| match b {
                        TransportBody::Json(v) => TransportBody::Json(
                            serde_json::from_str(&redact_secrets(&v.to_string()))
                                .unwrap_or(Value::Null),
                        ),
                        TransportBody::Form(p) => TransportBody::Form(redact_pairs(p, false)),
                        TransportBody::Text(t) => TransportBody::Text(redact_secrets(t)),
                    });
                    st.recorded.push_back(rec);
                    let f = st.next_fault.take();
                    let pos = st.rules.iter().position(|(m, _)| m.matches(&req));
                    let next = f.or_else(|| st.rules.remove(pos?).map(|(_, r)| r));
                    let h = next.is_none().then(|| st.handler.clone()).flatten();
                    (next, h)
                };
                let (m, u) = (req.method.as_str(), redact_secrets(&req.url));
                match (reply, handler) {
                    (Some(r), _) => r.into_result(),
                    (_, Some(h)) => h(&req),
                    _ => Err(ConnectorError::Http(format!("No mock: {m} {u}"))),
                }
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{mock::MockResponse::*, mock::*, *};
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn get(p: &str) -> TransportRequest {
        TransportRequest::get(format!("https://api.example.com{p}"))
    }
    fn is_guard(r: TransportResult) -> bool {
        matches!(r, Err(ConnectorError::GuardBlocked(_)))
    }
    async fn send(m: &MockJsonTransport, r: TransportRequest) -> TransportResponse {
        m.execute(r).await.unwrap()
    }

    #[tokio::test]
    async fn reqwest_blocks_insecure_urls_and_headers() {
        let tx = ReqwestTransport::default();
        assert!(tx.verify_ssl);
        let urls = "http://api.example.com/v1,file:///etc/passwd,ftp://f.example.com/a,https://u:p@api.example.com/v1,https://@api.example.com/v1,https://169.254.169.254/latest,https://metadata.google.internal/computeMetadata/v1,https://[fd00:ec2::254]/latest";
        for u in urls.split(',') {
            assert!(
                is_guard(tx.execute(TransportRequest::get(u)).await),
                "expected ReqwestTransport to block '{u}'"
            );
        }
        let strict = ReqwestTransport {
            allow_loopback_http: false,
            ..Default::default()
        };
        let loc = TransportRequest::get("http://127.0.0.1:8080/x");
        assert!(is_guard(strict.execute(loc).await));
        for (k, v) in [("Host", "evil.example.com"), ("X-T", "bad\r\nEvil: 1")] {
            assert!(is_guard(tx.execute(get("/v1").header(k, v)).await));
        }
        let imds_addr: SocketAddr = "169.254.169.254:443".parse().unwrap();
        let insecure_tls = ReqwestTransport {
            verify_ssl: false,
            ..Default::default()
        };
        let err = insecure_tls
            .execute_with_resolver(get("/v1"), |_, _| async move { Ok(vec![imds_addr]) })
            .await
            .unwrap_err();
        assert!(matches!(err, ConnectorError::GuardBlocked(_)));

        // DNS-pinned SSRF checks via deterministic resolver (zero sockets)
        assert!(is_guard(
            tx.execute_with_resolver(get("/v1"), |_, _| async move { Ok(vec![imds_addr]) })
                .await
        ));
        assert!(is_guard(
            tx.execute_with_resolver(get("/v1"), |_, _| async move { Ok(vec![]) })
                .await
        ));
        let non_loop_v4: SocketAddr = "10.0.0.5:3100".parse().unwrap();
        assert!(is_guard(
            tx.execute_with_resolver(
                TransportRequest::get("http://localhost:3100/ready"),
                |_, _| async move { Ok(vec![non_loop_v4]) },
            )
            .await
        ));
        assert!(is_guard(
            tx.execute(TransportRequest::get("https:@api.example.com/v1"))
                .await
        ));
        assert_eq!(
            resolve_reqwest_proxy_and_no_proxy(None, false),
            (None, true)
        );
        assert_eq!(
            resolve_reqwest_proxy_and_no_proxy(Some("   "), false),
            (None, true)
        );
        assert_eq!(
            resolve_reqwest_proxy_and_no_proxy(Some("https://proxy.example:8443"), true),
            (None, true)
        );
        assert_eq!(
            resolve_reqwest_proxy_and_no_proxy(Some(" https://proxy.example:8443 "), false),
            (Some("https://proxy.example:8443"), false)
        );
        let blank_proxy_tx = ReqwestTransport {
            https_proxy: Some("   ".into()),
            ..Default::default()
        };
        assert!(is_guard(
            blank_proxy_tx
                .execute_with_resolver(get("/v1"), |_, _| async move { Ok(vec![imds_addr]) })
                .await
        ));
    }

    #[tokio::test]
    async fn ssrf_pinned_transport_blocks_ssrf_even_with_insecure_tls() {
        let tx = SsrfPinnedReqwestTransport::default();
        assert!(tx.verify_ssl);
        for blocked_url in [
            "http://api.example.com/v1",
            "http://127.0.0.1:8080/x",
            "https://127.0.0.1/hook",
            "https://localhost./hook",
            "https://10.0.0.1/hook",
            "https://169.254.169.254/latest/meta-data/",
            "https://100.100.100.200/latest/meta-data/",
            "https://[fd00:ec2::254]/latest/meta-data/",
            "https://010.0.0.1/hook",
            "https://u:p@api.example.com/v1",
        ] {
            assert!(
                is_guard(tx.execute(TransportRequest::post(blocked_url)).await),
                "expected SsrfPinnedReqwestTransport to block '{blocked_url}'"
            );
        }
        assert!(is_guard(
            tx.execute(get("/v1").header("Host", "evil.example.com"))
                .await
        ));
        let insecure = SsrfPinnedReqwestTransport {
            verify_ssl: false,
            ..Default::default()
        };
        assert!(is_guard(
            insecure
                .execute(TransportRequest::post(
                    "https://169.254.169.254/latest/meta-data/"
                ))
                .await
        ));
    }

    #[tokio::test]
    async fn mock_redacts_bounds_faults_rules_and_stateful_handler() {
        let hdrs =
            "Authorization,X-API-Key,X-RFToken,Auth-Key,X-ApiKeys,ApiToken,x-xdr-auth-id,Cookie";
        let mock = MockJsonTransport::new();
        mock.set_handler(|_| Ok(TransportResponse::new(200, r#"{"ok":true}"#)));
        let kv = |a: &str, b: &str| (a.into(), b.into());
        let form = |s: &str| vec![kv("grant", "cc"), kv("client_secret", s)];
        let mut req = TransportRequest::post("https://a.example.com/v1").header("Accept", "json");
        req.query.push(kv("api_key", "mock-q-01"));
        req.body = Some(TransportBody::Form(form("mock-s-01")));
        req.headers
            .extend(hdrs.split(',').map(|h| kv(h, "mock-secret-val-01")));
        assert_eq!(send(&mock, req).await.json().unwrap()["ok"], json!(true));
        let rec = &mock.recorded_requests()[0];
        let h_ok = |h: &str| rec.header_value(h) == Some("[REDACTED]");
        assert!(hdrs.split(',').all(h_ok));
        assert_eq!(rec.header_value("Accept"), Some("json"));
        assert_eq!(rec.query, vec![kv("api_key", "[REDACTED]")]);
        assert_eq!(rec.body, Some(TransportBody::Form(form("[REDACTED]"))));
        for i in 0..(MAX_RECORDED_REQUESTS + 20) {
            send(&mock, get(&format!("/{i}"))).await;
        }
        assert_eq!(mock.recorded_requests().len(), MAX_RECORDED_REQUESTS);
        for code in [401u16, 403, 429, 503] {
            mock.inject_fault(Status(code, "err".into()));
            let err = send(&mock, get("/a")).await.ensure_success().unwrap_err();
            assert!(matches!(err, ConnectorError::Upstream { status, .. } if status == code));
        }
        for flt in [Timeout("c".into()), NetworkError("d".into())] {
            mock.inject_fault(flt);
            let r = mock.execute(get("/e")).await;
            assert!(matches!(r, Err(ConnectorError::Http(_))));
        }
        mock.inject_fault(MalformedJson("{bad".into()));
        let j = send(&mock, get("/j")).await.json();
        assert!(matches!(j, Err(ConnectorError::Http(_))));
        mock.inject_fault(Redirect(302, "https://other.example.com".into()));
        assert!(is_guard(send(&mock, get("/r")).await.ensure_success()));
        let qres = MockResponse::json(200, json!({"q": 1}));
        mock.enqueue(RequestMatcher::new(HttpMethod::Get, "/q"), qres);
        assert_eq!(send(&mock, get("/q")).await.json().unwrap()["q"], json!(1));
        let hits = Arc::new(AtomicUsize::new(0));
        let h = hits.clone();
        mock.set_handler(move |r| match r.header_value("authorization") {
            Some("Bearer mock-valid-01") => {
                let n = h.fetch_add(1, Ordering::SeqCst) + 1;
                Ok(TransportResponse::new(200, json!({"count": n}).to_string()))
            }
            _ => Ok(TransportResponse::new(401, "unauthorized")),
        });
        assert_eq!(send(&mock, get("/s")).await.status, 401);
        let req = get("/s").header("Authorization", "Bearer mock-valid-01");
        assert_eq!(send(&mock, req).await.json().unwrap()["count"], json!(1));
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }
}
