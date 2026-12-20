//! Pinned public Hub data, never an inventory or trust root from a delivery body.
use super::{Error, FILE_LIMIT, ModelFile, hex, inventory_digest, valid_path, validate_source};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use std::{collections::BTreeSet, time::Duration};

const HUB: &str = "https://huggingface.co";
const METADATA_LIMIT: usize = 4 * 1024 * 1024;
const RAW_LIMIT: u64 = 64 * 1024 * 1024;

#[derive(Deserialize)]
struct Repository {
    id: String,
    sha: String,
    siblings: Vec<Entry>,
}

#[derive(Deserialize)]
struct Entry {
    rfilename: String,
    size: u64,
    lfs: Option<Lfs>,
    #[serde(rename = "xetHash")]
    xet_hash: Option<String>,
}

#[derive(Deserialize)]
struct Lfs {
    size: u64,
    sha256: String,
}

/// Complete supported execution set selected at the origin. The private
/// constructor never accepts a controller-supplied file list or URL.
pub struct Inventory {
    pub(super) source: String,
    pub(super) revision: String,
    pub(super) files: Vec<ModelFile>,
    pub(super) digest: String,
    // Ordinary Git files were already read to compute their original SHA-256.
    // Keep these bounded bytes only for this preparation, not in the registry.
    pub(super) raw: std::collections::BTreeMap<String, Option<Vec<u8>>>,
}

impl Inventory {
    #[must_use]
    pub fn source(&self) -> &str {
        &self.source
    }

    #[must_use]
    pub fn revision(&self) -> &str {
        &self.revision
    }

    #[must_use]
    pub fn files(&self) -> &[ModelFile] {
        &self.files
    }

    #[must_use]
    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// Resolve the safetensors profile over the fixed public HTTPS origin.
    ///
    /// # Errors
    /// Rejects TLS errors, redirects, partial results, unsupported layouts,
    /// timeouts, ambiguous metadata and unavailable original file identities.
    pub async fn fetch(source: &str, revision: &str) -> Result<Self, Error> {
        validate_source(source, revision)?;
        let client = tokio::task::spawn_blocking(|| client(Duration::from_secs(30))).await??;
        tokio::time::timeout(Duration::from_secs(120), resolve(&client, source, revision)).await?
    }
}

// Public HTTPS uses the platform trust store, not the attestation transport.
pub(super) fn client(limit: Duration) -> Result<reqwest::Client, Error> {
    Ok(reqwest::Client::builder()
        .tls_version_min(reqwest::tls::Version::TLS_1_3)
        .https_only(true)
        .no_proxy()
        .referer(false)
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .connect_timeout(Duration::from_secs(5))
        .read_timeout(Duration::from_secs(60))
        .timeout(limit)
        .build()?)
}

// One budget per logical object, including redirects and resumed bodies.
// Never retain a signed URL or surface a provider error body.
#[derive(Default)]
pub(super) struct Retries(u8);

impl Retries {
    pub(super) async fn wait(&mut self, after: Option<u64>) -> Result<(), Error> {
        if self.0 >= 5 || after.is_some_and(|seconds| seconds > 60) {
            return Err("Hub retry limit reached".into());
        }
        let seconds = (1_u64 << self.0).max(after.unwrap_or(0));
        self.0 += 1;
        let [jitter] = crate::certificate::entropy::<1>()?;
        tokio::time::sleep(Duration::from_millis(seconds * 1000 + u64::from(jitter))).await;
        Ok(())
    }

    async fn send(
        &mut self,
        request: reqwest::RequestBuilder,
    ) -> Result<Option<reqwest::Response>, Error> {
        let after = match request.send().await {
            Ok(response) if matches!(response.status().as_u16(), 429 | 500 | 502 | 503 | 504) => {
                response
                    .headers()
                    .get(reqwest::header::RETRY_AFTER)
                    .map(|v| {
                        v.to_str()
                            .ok()
                            .and_then(|s| s.parse::<u64>().ok())
                            .ok_or("unsupported Hub retry delay")
                    })
                    .transpose()?
            }
            Ok(response) => return Ok(Some(response)),
            Err(error) if transient(&error) => None,
            Err(_) => return Err("Hub request failed".into()),
        };
        self.wait(after).await?;
        Ok(None)
    }
}

fn transient(error: &reqwest::Error) -> bool {
    use std::{error::Error as _, io::ErrorKind};
    if error.is_timeout() {
        return true;
    }
    let mut cause = error.source();
    while let Some(e) = cause {
        if let Some(io) = e.downcast_ref::<std::io::Error>() {
            return matches!(
                io.kind(),
                ErrorKind::ConnectionRefused
                    | ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::TimedOut
                    | ErrorKind::BrokenPipe
                    | ErrorKind::UnexpectedEof
            );
        }
        cause = e.source();
    }
    false
}

// INIT projects only the optional LFS host, not an authority for model identity.
pub(super) fn download_origin(path: &std::path::Path) -> Result<reqwest::Url, Error> {
    use std::io::{ErrorKind, Read as _};

    let mut origin = reqwest::Url::parse(HUB)?;
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(origin),
        Err(e) => return Err(e.into()),
    };
    let mut host = String::new();
    file.take(254).read_to_string(&mut host)?;
    if host.len() > 253
        || !host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err("invalid model host".into());
    }
    origin
        .set_host(Some(&host))
        .map_err(|_| "invalid model host")?;
    if !origin
        .host_str()
        .is_some_and(|name| name.eq_ignore_ascii_case(&host))
    {
        return Err("noncanonical model host".into());
    }
    Ok(origin)
}

// Only the first authenticated resolve response may delegate a transfer.
// The target supplies bytes, never an inventory, digest or another redirect.
fn location(headers: &reqwest::header::HeaderMap) -> Result<reqwest::Url, Error> {
    let mut values = headers.get_all(reqwest::header::LOCATION).iter();
    let value = values
        .next()
        .and_then(|v| v.to_str().ok())
        .ok_or("missing Hub location")?;
    if values.next().is_some()
        || value.len() > 16 * 1024
        || value.contains('\\')
        || value.bytes().any(|b| !b.is_ascii_graphic())
    {
        return Err("invalid Hub location".into());
    }
    // Reject missing authority and even empty userinfo before URL normalization.
    let authority = value
        .strip_prefix("https://")
        .and_then(|rest| rest.split(['/', '?', '#']).next())
        .filter(|host| !host.is_empty() && !host.contains('@'))
        .ok_or("invalid Hub location")?;
    let url = reqwest::Url::parse(value).map_err(|_| "invalid Hub location")?;
    if authority.ends_with(':') || url.port().is_some() || url.fragment().is_some() {
        return Err("unsupported Hub download origin".into());
    }
    Ok(url)
}

impl Inventory {
    /// Retain the independently authenticated file list and Git/LFS distinction,
    /// but not the original Git bytes across preparations.
    pub(crate) fn metadata(self: std::sync::Arc<Self>) -> Result<std::sync::Arc<Self>, Error> {
        let mut inventory = self;
        if inventory.raw.values().any(Option::is_some) {
            let owned = std::sync::Arc::get_mut(&mut inventory).ok_or("inventory still in use")?;
            for bytes in owned.raw.values_mut() {
                *bytes = None;
            }
        }
        Ok(inventory)
    }

    pub(super) async fn git_bytes<'a>(
        &'a self,
        http: &reqwest::Client,
        entry: &ModelFile,
    ) -> Result<Option<std::borrow::Cow<'a, [u8]>>, Error> {
        match self.raw.get(&entry.path) {
            Some(Some(bytes)) => Ok(Some(std::borrow::Cow::Borrowed(bytes))),
            Some(None) => {
                let path = format!("{}/raw/{}/{}", self.source, self.revision, entry.path);
                let bytes = get(http, &path, entry.size).await?;
                Ok(Some(std::borrow::Cow::Owned(bytes)))
            }
            None => Ok(None),
        }
    }

    fn resolve_url(&self, origin: &reqwest::Url, entry: &ModelFile) -> reqwest::Url {
        let mut url = origin.clone();
        url.set_path(&format!(
            "/{}/resolve/{}/{}",
            self.source, self.revision, entry.path
        ));
        url
    }

    pub(super) async fn download(
        &self,
        http: &reqwest::Client,
        origin: &reqwest::Url,
        entry: &ModelFile,
        offset: u64,
        retries: &mut Retries,
    ) -> Result<Option<reqwest::Response>, Error> {
        let get = |url: reqwest::Url| {
            let mut request = http.get(url).header("accept-encoding", "identity");
            if offset > 0 {
                request = request.header("range", format!("bytes={offset}-"));
            }
            request
        };
        let Some(response) = retries.send(get(self.resolve_url(origin, entry))).await? else {
            return Ok(None);
        };
        if matches!(
            response.status(),
            reqwest::StatusCode::FOUND | reqwest::StatusCode::TEMPORARY_REDIRECT
        ) {
            let target = location(response.headers())?;
            return retries.send(get(target)).await;
        }
        Ok(Some(response))
    }
}

fn entries(bytes: &[u8], source: &str, revision: &str) -> Result<Vec<Entry>, Error> {
    if bytes.len() > METADATA_LIMIT {
        return Err("Hub metadata too large".into());
    }
    let repo: Repository = serde_json::from_slice(bytes)?;
    if repo.id != source || repo.sha != revision || repo.siblings.len() > FILE_LIMIT {
        return Err("unexpected Hub repository or revision".into());
    }

    let mut paths = BTreeSet::new();
    let mut files = Vec::new();
    let mut raw = 0_u64;
    for entry in repo.siblings {
        let path = &entry.rfilename;
        if !valid_path(path) || !paths.insert(path.clone()) {
            return Err("invalid Hub file path".into());
        }
        // The measured loader is safetensors-only. Exclude alternate exports
        // before counting raw bytes or resolving hashes. Nothing outside this
        // selection can be downloaded or projected into the execution view.
        if matches!(path.as_str(), ".gitattributes" | "README.md" | "LICENSE")
            || path.starts_with("onnx/")
            || path.ends_with(".bin.index.json")
            || matches!(
                path.rsplit_once('.'),
                Some((
                    _,
                    "onnx" | "onnx_data" | "bin" | "gguf" | "pt" | "pth" | "h5" | "msgpack"
                ))
            )
        {
            continue;
        }
        if !matches!(
            path.rsplit_once('.'),
            Some((
                _,
                "safetensors" | "json" | "txt" | "model" | "jinja" | "tiktoken" | "bpe"
            ))
        ) {
            return Err("unsupported Hub file type".into());
        }
        if let Some(lfs) = &entry.lfs {
            if lfs.size != entry.size || !hex(&lfs.sha256, 64) {
                return Err("invalid Hub LFS identity".into());
            }
        } else {
            // A Git blob ID or a Xet hash is not a raw SHA-256. Do not hash
            // the text of an unresolved pointer as the original file.
            raw = raw
                .checked_add(entry.size)
                .ok_or("Hub file size overflow")?;
            if raw > RAW_LIMIT || entry.xet_hash.is_some() {
                return Err("unsupported Hub original file".into());
            }
        }
        files.push(entry);
    }
    if !paths.contains("config.json")
        || !files
            .iter()
            .any(|e| e.rfilename.ends_with(".safetensors") && e.size > 0)
    {
        return Err("missing model configuration or weights".into());
    }
    files.sort_unstable_by(|a, b| a.rfilename.cmp(&b.rfilename));
    Ok(files)
}

async fn get(client: &reqwest::Client, path: &str, limit: u64) -> Result<Vec<u8>, Error> {
    let mut retries = Retries::default();
    'request: loop {
        let request = client
            .get(format!("{HUB}/{path}"))
            .header("accept-encoding", "identity")
            .timeout(Duration::from_secs(30));
        let Some(mut response) = retries.send(request).await? else {
            continue;
        };
        if response.status() != reqwest::StatusCode::OK
            || response.headers().contains_key("content-encoding")
            || response.headers().contains_key("content-range")
            || response.content_length().is_some_and(|n| n > limit)
        {
            return Err("invalid Hub response".into());
        }
        let mut bytes = Vec::new();
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) => {
                    if bytes.len().saturating_add(chunk.len()) > usize::try_from(limit)? {
                        return Err("Hub response too large".into());
                    }
                    bytes.extend_from_slice(&chunk);
                }
                Ok(None) => return Ok(bytes),
                Err(e) if transient(&e) || e.is_body() => {
                    retries.wait(None).await?;
                    continue 'request;
                }
                Err(_) => return Err("Hub read failed".into()),
            }
        }
    }
}

async fn resolve(
    client: &reqwest::Client,
    source: &str,
    revision: &str,
) -> Result<Inventory, Error> {
    let path = format!("api/models/{source}/revision/{revision}?blobs=true");
    let data = get(client, &path, METADATA_LIMIT as u64).await?;
    let mut files = Vec::new();
    let mut raw = std::collections::BTreeMap::new();
    for entry in entries(&data, source, revision)? {
        let path = entry.rfilename;
        let sha256 = if let Some(lfs) = entry.lfs {
            lfs.sha256
        } else {
            let url = format!("{source}/raw/{revision}/{path}");
            let bytes = get(client, &url, entry.size).await?;
            if bytes.len() as u64 != entry.size
                || bytes.starts_with(b"version https://git-lfs.github.com/spec/")
            {
                return Err("missing original Hub bytes".into());
            }
            let hash = format!("{:x}", Sha256::digest(&bytes));
            raw.insert(path.clone(), Some(bytes));
            hash
        };
        files.push(ModelFile {
            path,
            size: entry.size,
            sha256,
        });
    }
    let digest = inventory_digest(source, revision, &files)?;
    Ok(Inventory {
        source: source.into(),
        revision: revision.into(),
        files,
        digest,
        raw,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test(start_paused = true)]
    async fn retry_budget_is_shared_and_bounded() {
        let mut retries = Retries::default();
        for seconds in [1, 2, 4, 8, 16] {
            let start = tokio::time::Instant::now();
            retries.wait(None).await.unwrap();
            assert_eq!(start.elapsed().as_secs(), seconds);
        }
        assert!(retries.wait(None).await.is_err());
        let mut limited = Retries::default();
        assert!(limited.wait(Some(61)).await.is_err());
        let start = tokio::time::Instant::now();
        limited.wait(Some(20)).await.unwrap();
        assert_eq!(start.elapsed().as_secs(), 20);
    }

    #[test]
    fn remembered_metadata_drops_bytes_without_forgetting_git_paths() {
        use std::sync::Arc;
        let inventory = Arc::new(Inventory {
            source: "org/repo".into(),
            revision: "a".repeat(40),
            files: vec![],
            digest: format!("sha256:{}", "a".repeat(64)),
            raw: std::collections::BTreeMap::from([("config.json".into(), Some(b"{}".to_vec()))]),
        })
        .metadata()
        .unwrap();
        assert_eq!(inventory.raw.get("config.json"), Some(&None));
        assert!(!inventory.raw.contains_key("model.safetensors"));
        let reused = Arc::clone(&inventory).metadata().unwrap();
        assert!(Arc::ptr_eq(&inventory, &reused));
    }

    #[test]
    fn model_host_changes_only_the_resolve_authority() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("model-host");
        let inventory = Inventory {
            source: "org/repo".into(),
            revision: "a".repeat(40),
            files: vec![],
            digest: format!("sha256:{}", "b".repeat(64)),
            raw: std::collections::BTreeMap::new(),
        };
        let entry = ModelFile {
            path: "weights/part.safetensors".into(),
            size: 1,
            sha256: "c".repeat(64),
        };
        let url = |base: &reqwest::Url| inventory.resolve_url(base, &entry);
        let default = download_origin(&file).unwrap();
        assert_eq!(
            url(&default).as_str(),
            format!(
                "https://huggingface.co/org/repo/resolve/{}/weights/part.safetensors",
                inventory.revision
            )
        );
        std::fs::write(&file, "Models.Example").unwrap();
        let mirror = download_origin(&file).unwrap();
        assert_eq!(url(&mirror).host_str(), Some("models.example"));
        assert_eq!(url(&mirror).path(), url(&default).path());
        assert_eq!(url(&mirror).scheme(), "https");
        assert_eq!(url(&mirror).port_or_known_default(), Some(443));
        std::fs::write(&file, "10.0.0.1").unwrap();
        assert_eq!(download_origin(&file).unwrap().host_str(), Some("10.0.0.1"));
        for invalid in [
            "",
            "https://a",
            "a:443",
            "user@a",
            "a/b",
            "a?b",
            "a#b",
            "a..b",
            "-a",
            "a-",
            "a\n",
            "127.1",
            "0x7f000001",
            &"a".repeat(64),
        ] {
            std::fs::write(&file, invalid).unwrap();
            assert!(download_origin(&file).is_err(), "{invalid:?}");
        }
        assert!(download_origin(dir.path()).is_err());
    }

    #[test]
    fn resolve_may_delegate_to_one_absolute_https_location() {
        use reqwest::header::{HeaderMap, LOCATION};
        let mut headers = HeaderMap::new();
        assert!(location(&headers).is_err());
        for (value, allowed) in [
            ("https://us.aws.cdn.hf.co/file?test", true),
            ("https://cas-bridge.xethub.hf.co/file", true),
            ("https://us.gcp.cdn.hf.co/file", true),
            ("https://new-storage.example:443/file?sig=a%2Fb", true),
            ("https://127.0.0.1/file", true),
            ("https://user@storage.example/file", false),
            ("https://@storage.example/file", false),
            ("https://storage.example/file#fragment", false),
            ("https://storage.example:/file", false),
            ("https:///storage.example/file", false),
            ("http://storage.example/file", false),
            ("https://storage.example:8443/file", false),
            ("/other", false),
        ] {
            headers.insert(LOCATION, value.parse().unwrap());
            assert_eq!(location(&headers).is_ok(), allowed);
        }
        let cdn = "https://us.aws.cdn.hf.co/file"
            .parse::<reqwest::header::HeaderValue>()
            .unwrap();
        headers.insert(LOCATION, cdn.clone());
        headers.append(LOCATION, cdn);
        assert!(location(&headers).is_err());
    }

    #[test]
    fn alternate_exports_never_enter_the_safetensors_inventory() {
        let commit = "a".repeat(40);
        let mut repo = json!({"id":"org/repo", "sha":commit, "siblings":[
            {"rfilename":"config.json","size":2},
            {"rfilename":"tokenizer.json","size":7},
            {"rfilename":"model.safetensors.index.json","size":50},
            {"rfilename":"model-00001-of-00001.safetensors","size":10,"lfs":{"size":10,"sha256":"b".repeat(64)}}
        ]});
        let parse =
            |v: &serde_json::Value| entries(&serde_json::to_vec(v).unwrap(), "org/repo", &commit);
        let selected = |v: &serde_json::Value| {
            parse(v)
                .unwrap()
                .into_iter()
                .map(|e| e.rfilename)
                .collect::<Vec<_>>()
        };
        let expected = selected(&repo);
        assert_eq!(expected.len(), 4);
        for path in [
            "onnx/config.json",
            "onnx/model.onnx",
            "model.onnx_data",
            "pytorch_model.bin",
            "pytorch_model.bin.index.json",
            "other.gguf",
        ] {
            repo["siblings"]
                .as_array_mut()
                .unwrap()
                .push(json!({"rfilename":path,"size":RAW_LIMIT + 1}));
        }
        assert_eq!(selected(&repo), expected);
        repo["siblings"].as_array_mut().unwrap().remove(3);
        assert!(parse(&repo).is_err(), "no fallback to alternate weights");
    }

    #[test]
    fn origin_selects_every_input_and_never_substitutes_a_blob_id() {
        let commit = "a".repeat(40);
        let repo = json!({"id":"org/repo", "sha":commit, "siblings":[
            {"rfilename":"weights.safetensors","size":7,"lfs":{"size":7,"sha256":"b".repeat(64)}},
            {"rfilename":"config.json","size":2,"blobId":"c".repeat(40)},
            {"rfilename":"README.md","size":1}, {"rfilename":"tokenizer.json","size":4}
        ]});
        let parse =
            |v: &serde_json::Value| entries(&serde_json::to_vec(v).unwrap(), "org/repo", &commit);
        let files = parse(&repo).unwrap();
        assert_eq!(files.len(), 3);
        assert!(files[0].lfs.is_none());
        assert_eq!(files[1].rfilename, "tokenizer.json");
        for (pointer, value) in [
            ("/id", json!("other/repo")),
            ("/sha", json!("b".repeat(40))),
            ("/siblings/0/lfs/size", json!(8)),
            ("/siblings/0/lfs/sha256", json!("f".repeat(40))),
            ("/siblings/3/rfilename", json!("config.json")),
            ("/siblings/3/rfilename", json!("../code.json")),
            ("/siblings/3/rfilename", json!("model.py")),
            ("/siblings/3/rfilename", json!("../model.bin")),
            ("/siblings/3/rfilename", json!("onnx/../config.json")),
            ("/siblings/3/rfilename", json!("unknown.dat")),
        ] {
            let mut bad = repo.clone();
            *bad.pointer_mut(pointer).unwrap() = value;
            assert!(parse(&bad).is_err());
        }
    }
}
