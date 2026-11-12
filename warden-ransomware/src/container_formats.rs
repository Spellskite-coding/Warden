/// Magic-byte prefixes of common legitimate compressed/container formats
/// that a workstation's `Documents` legitimately holds: `.docx`/`.xlsx`/
/// `.pptx`/`.odt`/`.jar` are all ZIP containers, so bulk-editing a folder
/// of office documents (a mail-merge macro, a batch report generator)
/// produces exactly the same near-8.0-bits/byte entropy signature the
/// burst heuristic otherwise treats as ransomware ciphertext - a
/// realistic false positive, not a contrived edge case, since Office's
/// own file formats compress internally.
///
/// Genuine ransomware output has no reason to preserve these headers: it
/// overwrites a file with its own ciphertext blob, not something that
/// still starts with a valid ZIP/PDF/JPEG/etc. signature - so checking
/// for one is a real distinguishing signal, not just security theater.
/// A sample this test still classifies as suspicious (no recognized
/// header) is scored purely on entropy exactly as before; this only ever
/// makes the detector *more* lenient, never less.
const KNOWN_CONTAINER_MAGIC: &[&[u8]] = &[
    b"PK\x03\x04", // ZIP-based: docx/xlsx/pptx/odt/ods/odp/jar/apk/epub
    b"PK\x05\x06", // empty ZIP archive
    b"PK\x07\x08", // spanned ZIP archive
    b"\x1f\x8b",   // gzip
    b"BZh",        // bzip2
    b"\xFD7zXZ\x00", // xz
    b"7z\xBC\xAF\x27\x1C", // 7-zip
    b"Rar!\x1a\x07", // rar
    b"%PDF",       // PDF
    b"\xFF\xD8\xFF", // JPEG
    b"\x89PNG\r\n\x1a\n", // PNG
];

/// Whether `sample` (the file's first chunk, as already read for entropy
/// scoring - see `fanotify_monitor::sample_entropy_via_fd`) starts with a
/// recognized container/compressed format signature. Every signature
/// here is well under the first chunk's size, so sampling less than the
/// full file from offset 0 doesn't affect this check.
pub fn is_known_container_format(sample: &[u8]) -> bool {
    KNOWN_CONTAINER_MAGIC.iter().any(|magic| sample.starts_with(magic))
}

/// Whether a file that starts with a known container signature also ENDS
/// the way a genuine file of that format does: JPEG end-of-image marker,
/// PNG `IEND` chunk, ZIP end-of-central-directory record, PDF `%%EOF`.
/// `tail` is the file's last sampled bytes. A forgery that only prepends a
/// magic number over ciphertext fails this; it is used (together with
/// "newly created") to stop counting genuine imports - copying a camera
/// card into Pictures, unpacking documents - as encryption bursts.
pub fn is_structurally_complete(head: &[u8], tail: &[u8]) -> bool {
    let tail_window = |n: usize| &tail[tail.len().saturating_sub(n)..];
    let contains = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).any(|w| w == needle);
    if head.starts_with(b"\xFF\xD8\xFF") {
        return contains(tail_window(32), b"\xFF\xD9");
    }
    if head.starts_with(b"\x89PNG\r\n\x1a\n") {
        return contains(tail_window(32), b"IEND");
    }
    if head.starts_with(b"PK\x03\x04") {
        return contains(tail_window(2048), b"PK\x05\x06");
    }
    if head.starts_with(b"%PDF") {
        return contains(tail_window(1024), b"%%EOF");
    }
    false
}

/// Executables and static libraries: dense machine code makes their
/// sub-blocks look random-ish, so the intermittent-encryption block check
/// (`entropy::random_block_fraction`) is not applied to them - a build
/// writing object files into a watched directory is not encryption.
pub fn is_code_object(head: &[u8]) -> bool {
    head.starts_with(b"\x7fELF") || head.starts_with(b"!<arch>\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_zip_based_office_documents() {
        let mut docx = b"PK\x03\x04".to_vec();
        docx.extend_from_slice(&[0u8; 100]);
        assert!(is_known_container_format(&docx));
    }

    #[test]
    fn recognizes_pdf() {
        assert!(is_known_container_format(b"%PDF-1.7\n..."));
    }

    #[test]
    fn does_not_flag_random_ciphertext_as_a_container() {
        let ciphertext = [0xA3u8, 0x7Fu8, 0x01u8, 0x9Cu8, 0x44u8, 0x88u8, 0x12u8, 0xEEu8];
        assert!(!is_known_container_format(&ciphertext));
    }

    #[test]
    fn genuine_endings_are_recognised_and_bare_magic_is_not() {
        let mut jpeg = b"\xFF\xD8\xFF\xE0".to_vec();
        jpeg.extend_from_slice(&[0x42; 100]);
        assert!(!is_structurally_complete(&jpeg, &jpeg), "magic over random-ish content, no EOI");
        jpeg.extend_from_slice(b"\xFF\xD9");
        assert!(is_structurally_complete(&jpeg, &jpeg));
        let zip_forgery = b"PK\x03\x04\x01\x02\x03\x04".to_vec();
        assert!(!is_structurally_complete(&zip_forgery, &zip_forgery));
        assert!(is_structurally_complete(b"%PDF-1.7", b"...trailer\n%%EOF\n"));
        assert!(!is_structurally_complete(b"\xA3\x7F", b"\xFF\xD9"), "no known head");
    }

    #[test]
    fn code_objects_are_recognised() {
        assert!(is_code_object(b"\x7fELF\x02\x01"));
        assert!(is_code_object(b"!<arch>\n/   "));
        assert!(!is_code_object(b"PK\x03\x04"));
    }

    #[test]
    fn empty_sample_is_not_a_container() {
        assert!(!is_known_container_format(&[]));
    }
}
