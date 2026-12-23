//! The body of `POST /v1/transfers/send`.
//!
//! The client opens the files it sends and streams their names and contents, so
//! the operating system applies the caller's own permissions. Nothing in the
//! request is a path on the daemon's side.
//!
//! The body is a sequence of headers, some followed by the bytes they announce.
//! A header is its length as a big-endian `u32`, then that many bytes of JSON:
//!
//! 1. A [`SendFileRequest`]. For a file, its content follows.
//! 2. For a directory, an [`UploadEntry::File`] for each file in it, followed by
//!    the content of that file.
//! 3. [`UploadEntry::End`]. An upload without it was cut off.

use anyhow::ensure;
use bytes::Bytes;
use serde::{Deserialize, Serialize};

pub const UPLOAD_CONTENT_TYPE: &str = "application/vnd.tunnet.upload";

/// The first Local API version that takes uploads.
pub const UPLOAD_API_VERSION: u32 = 3;

pub const MAX_UPLOAD_HEADER_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct SendFileRequest {
    /// A hostname, a mesh IP, an endpoint id or `tag:name`.
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// What the receiver calls the file or directory.
    pub name: String,
    pub content: SendContent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum SendContent {
    File {
        size: u64,
    },
    /// `size` is the sum of its files, announced so that the daemon can refuse
    /// what does not fit before it arrives.
    Directory {
        size: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum UploadEntry {
    /// `name` is relative to the directory that is sent, separated by `/`.
    File {
        name: String,
        size: u64,
    },
    End,
}

pub fn encode_upload_header(header: &impl Serialize) -> anyhow::Result<Bytes> {
    let mut bytes = vec![0; size_of::<u32>()];
    serde_json::to_writer(&mut bytes, header)?;
    let len = bytes.len() - size_of::<u32>();
    ensure!(
        len <= MAX_UPLOAD_HEADER_BYTES,
        "the target, message or name is too long to send"
    );
    bytes[..size_of::<u32>()].copy_from_slice(&u32::try_from(len)?.to_be_bytes());
    Ok(bytes.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_send_request_has_no_room_for_a_path() {
        let request = serde_json::json!({
            "target": "db",
            "name": "photo.jpg",
            "content": { "file": { "size": 6 } },
        });
        serde_json::from_value::<SendFileRequest>(request.clone()).unwrap();

        let mut with_path = request;
        with_path["path"] = "/etc/shadow".into();
        let refused = serde_json::from_value::<SendFileRequest>(with_path).unwrap_err();

        assert!(refused.to_string().contains("unknown field `path`"));
    }

    #[test]
    fn a_header_is_its_length_and_json() {
        let header = encode_upload_header(&UploadEntry::End).unwrap();
        assert_eq!(&header[..], b"\0\0\0\x05\"end\"");
    }

    #[test]
    fn a_header_that_the_daemon_would_refuse_is_not_sent() {
        let name = "a".repeat(MAX_UPLOAD_HEADER_BYTES);
        encode_upload_header(&UploadEntry::File { name, size: 0 }).unwrap_err();
    }
}
