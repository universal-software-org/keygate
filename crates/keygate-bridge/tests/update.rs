use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

use keygate_bridge::update::{
    download_to_file_from, fetch_manifest_from, installer_url, manifest_url,
};

fn serve_once(body: Vec<u8>) -> (String, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 1024];
        let _ = stream.read(&mut buf);
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(header.as_bytes()).unwrap();
        stream.write_all(&body).unwrap();
    });
    (format!("http://{addr}/asset"), handle)
}

#[test]
fn builds_compiled_in_github_urls_and_rejects_bad_versions() {
    assert_eq!(
        manifest_url("stable").unwrap(),
        "https://github.com/universal-software-org/keygate/releases/latest/download/update.txt"
    );
    assert_eq!(
        manifest_url("nightly").unwrap(),
        "https://github.com/universal-software-org/keygate/releases/download/nightly/update.txt"
    );
    assert!(manifest_url("beta").is_err());

    assert_eq!(
        installer_url("stable", "0.2.0").unwrap(),
        "https://github.com/universal-software-org/keygate/releases/download/v0.2.0/keygate-setup.exe"
    );
    assert_eq!(
        installer_url("nightly", "0.2.1-nightly.5").unwrap(),
        "https://github.com/universal-software-org/keygate/releases/download/nightly/keygate-setup.exe"
    );
    assert!(installer_url("stable", "../evil").is_err());
}

#[test]
fn fetches_manifest_and_downloads_verified_installer() {
    let (url, h) = serve_once(b"channel=stable\nversion=0.2.0\n".to_vec());
    let text = fetch_manifest_from(&url, true).unwrap();
    h.join().unwrap();
    assert!(text.contains("version=0.2.0"));

    let payload = b"fake-installer-bytes".to_vec();
    let (url2, h2) = serve_once(payload.clone());
    let dir = std::env::temp_dir().join(format!("keygate-bridge-dl-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let out = dir.join("keygate-setup.exe");

    // Wrong hash must fail and leave no output file.
    let (url_bad, h_bad) = serve_once(payload.clone());
    let bad = download_to_file_from(&url_bad, &out, "0".repeat(64).as_str(), payload.len() as u64, true);
    h_bad.join().unwrap();
    assert!(bad.is_err());
    assert!(!out.exists());

    // Compute real SHA-256 of payload to verify matching path.
    let real_sha = {
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(&payload);
        digest.iter().map(|b| format!("{b:02x}")).collect::<String>()
    };
    download_to_file_from(&url2, &out, &real_sha, payload.len() as u64, true).unwrap();
    h2.join().unwrap();
    assert_eq!(std::fs::read(&out).unwrap(), payload);

    let _ = std::fs::remove_dir_all(&dir);
}
