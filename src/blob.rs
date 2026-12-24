use crate::fs_util::{
    ensure_regular, open_blob_read, open_regular_read, persist_noclobber_with_retry,
    preallocate_file, single_link, sync_parent_dir, valid_key,
};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Seek, Write};
use std::path::Path;
use zstd::stream::raw::{DParameter, InBuffer, Operation, OutBuffer};

const RAW: &[u8] = b"DyRaw01\0";
const ZSTD_MAGIC: &[u8] = &[0x28, 0xb5, 0x2f, 0xfd];
const TEMP: &str = ".dyrust-blob-";
const SMALL_IO_BUF: usize = 16 * 1024;
const LARGE_IO_BUF: usize = 128 * 1024;
const ZSTD_CONTENT_CHECKSUM_FLAG: u8 = 0x04;

pub(crate) struct RestoreScratch {
    decoder: zstd::stream::raw::Decoder<'static>,
    in_buf: Vec<u8>,
    out_buf: Vec<u8>,
}

impl RestoreScratch {
    pub(crate) fn new() -> Result<Self> {
        let mut decoder = zstd::stream::raw::Decoder::new()?;
        decoder.set_parameter(DParameter::WindowLogMax(27))?;
        Ok(Self {
            decoder,
            in_buf: vec![0u8; LARGE_IO_BUF],
            out_buf: vec![0u8; LARGE_IO_BUF],
        })
    }
}

pub(crate) fn cleanup_temps(dir: &Path) -> Result<()> {
    for item in fs::read_dir(dir)? {
        let item = item?;
        if item
            .file_name()
            .to_str()
            .and_then(|s| s.strip_prefix(TEMP))
            .is_some_and(|s| s.len() == 12 && s.bytes().all(|b| b.is_ascii_alphanumeric()))
        {
            ensure_regular(&item.path())?;
            fs::remove_file(item.path())?;
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn digest(source: &Path, size: u64) -> Result<String> {
    copy_hashed(&mut open_regular_read(source)?, &mut io::sink(), size)
}

#[cfg(test)]
pub(crate) fn store(dir: &Path, source: &Path) -> Result<String> {
    let size = ensure_regular(source)?.len();
    publish_file(dir, source, size)
}

pub(crate) fn publish_file(dir: &Path, source: &Path, size: u64) -> Result<String> {
    let mut input = open_regular_read(source)?;
    let mut temp = tempfile::Builder::new()
        .prefix(TEMP)
        .rand_bytes(12)
        .tempfile_in(dir)?;
    let out = temp.as_file_mut();
    let mut encoder = zstd::stream::write::Encoder::new(&mut *out, 1)?;
    encoder.set_pledged_src_size(Some(size))?;
    encoder.include_checksum(true)?;
    let key = copy_hashed(&mut input, &mut encoder, size)?;
    encoder.finish()?;
    ensure!(valid_key(&key), "invalid blob key");
    let path = dir.join(&key);
    if path.try_exists()? {
        verify(dir, &key, size)?;
        return Ok(key);
    }
    if out.metadata()?.len() >= size - size / 20 {
        input.rewind()?;
        out.rewind()?;
        out.set_len(0)?;
        out.write_all(RAW)?;
        ensure!(
            copy_hashed(&mut input, out, size)? == key,
            "source changed while packing {source:?}"
        );
    }
    out.sync_all()?;
    if persist_noclobber_with_retry(temp, &path).with_context(|| format!("publish {path:?}"))? {
        sync_parent_dir(&path);
        Ok(key)
    } else {
        verify(dir, &key, size)?;
        Ok(key)
    }
}

#[cfg(test)]
pub(crate) fn publish(dir: &Path, source: &Path, key: &str, size: u64) -> Result<()> {
    ensure!(valid_key(key), "invalid blob key");
    let path = dir.join(key);
    if path.try_exists()? {
        return verify(dir, key, size);
    }
    let actual = publish_file(dir, source, size)?;
    ensure!(actual == key, "source changed while packing {source:?}");
    verify(dir, key, size)
}

#[cfg(test)]
pub(crate) fn restore(dir: &Path, key: &str, size: u64, dest: &Path) -> Result<File> {
    let mut scratch = RestoreScratch::new()?;
    restore_with_scratch(dir, key, size, dest, &mut scratch, true)
}

pub(crate) fn restore_with_scratch(
    dir: &Path,
    key: &str,
    size: u64,
    dest: &Path,
    scratch: &mut RestoreScratch,
    verify_sha256: bool,
) -> Result<File> {
    let mut file = File::create_new(dest)?;
    preallocate_file(&file, size);
    if let Err(err) = decode_with_scratch(dir, key, size, &mut file, scratch, verify_sha256) {
        drop(file);
        let _ = fs::remove_file(dest);
        return Err(err).with_context(|| format!("restore {dest:?}"));
    }
    Ok(file)
}

fn fill_header(input: &mut File, buf: &mut [u8], min_bytes: usize) -> io::Result<usize> {
    let mut filled = 0usize;
    while filled < min_bytes {
        let n = input.read(&mut buf[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

fn decode_with_scratch(
    dir: &Path,
    key: &str,
    size: u64,
    output: &mut impl Write,
    scratch: &mut RestoreScratch,
    verify_sha256: bool,
) -> Result<()> {
    ensure!(valid_key(key), "invalid blob key");
    let (mut file, _blob_size) = open_blob_read(&dir.join(key))?;
    let filled = fill_header(&mut file, &mut scratch.in_buf, RAW.len())?;
    let header = &scratch.in_buf[..filled];
    if header.starts_with(RAW) {
        let mut hasher = Sha256::new();
        let mut left = size;
        let prefilled = &scratch.in_buf[RAW.len()..filled];
        if !prefilled.is_empty() {
            ensure!(prefilled.len() as u64 <= left, "file exceeds expected size");
            hasher.update(prefilled);
            output.write_all(prefilled)?;
            left -= prefilled.len() as u64;
        }
        while left != 0 {
            let want = left.min(scratch.in_buf.len() as u64) as usize;
            let n = file.read(&mut scratch.in_buf[..want])?;
            ensure!(n > 0, "unexpected eof in blob {key}");
            hasher.update(&scratch.in_buf[..n]);
            output.write_all(&scratch.in_buf[..n])?;
            left -= n as u64;
        }
        ensure!(
            file.read(&mut scratch.in_buf[..1])? == 0,
            "trailing data in blob {key}"
        );
        ensure!(
            hex::encode(hasher.finalize()) == key,
            "digest mismatch for blob {key}"
        );
        return Ok(());
    }
    ensure!(
        filled >= 5 && header.starts_with(ZSTD_MAGIC),
        "unknown blob format {key}"
    );
    let has_checksum = (header[4] & ZSTD_CONTENT_CHECKSUM_FLAG) != 0;
    let force_verify = std::env::var_os("DYRUST_VERIFY_RESTORE").is_some_and(|v| v == "1");
    let must_hash = verify_sha256 || !has_checksum || force_verify;
    scratch.decoder.reinit()?;
    let mut hasher = must_hash.then(Sha256::new);
    let mut in_pos = 0usize;
    let mut in_len = filled;
    let mut total = 0u64;
    let mut finished = false;
    loop {
        if in_pos == in_len {
            in_len = file.read(&mut scratch.in_buf)?;
            in_pos = 0;
        }
        let mut in_buf = InBuffer::around(&scratch.in_buf[in_pos..in_len]);
        let mut out_buf = OutBuffer::around(&mut scratch.out_buf);
        let remaining = scratch
            .decoder
            .run(&mut in_buf, &mut out_buf)
            .with_context(|| format!("decompress blob {key}"))?;
        let read_now = in_buf.pos();
        let written = out_buf.pos();
        in_pos += read_now;
        if written > 0 {
            total = total
                .checked_add(written as u64)
                .context("file exceeds expected size")?;
            ensure!(total <= size, "file exceeds expected size");
            if let Some(h) = &mut hasher {
                h.update(&scratch.out_buf[..written]);
            }
            output.write_all(&scratch.out_buf[..written])?;
        }
        if remaining == 0 {
            finished = true;
            break;
        }
        if read_now == 0 && written == 0 {
            break;
        }
    }
    ensure!(finished, "incomplete zstd frame in blob {key}");
    ensure!(total == size, "size mismatch for blob {key}");
    ensure!(
        in_pos == in_len && file.read(&mut scratch.in_buf[..1])? == 0,
        "trailing data in blob {key}"
    );
    if let Some(h) = hasher {
        ensure!(
            hex::encode(h.finalize()) == key,
            "digest mismatch for blob {key}"
        );
    }
    Ok(())
}

pub(crate) fn quick_verify(dir: &Path, key: &str) -> Result<()> {
    ensure!(valid_key(key), "invalid blob key");
    let mut file = open_regular_read(&dir.join(key))?;
    ensure!(single_link(&file)?, "hard-linked blob {key}");
    let mut header = [0u8; 8];
    let mut read = 0usize;
    while read < header.len() {
        let n = file.read(&mut header[read..])?;
        if n == 0 {
            break;
        }
        read += n;
    }
    let slice = &header[..read];
    ensure!(read >= RAW.len(), "truncated blob {key}");
    ensure!(
        slice.starts_with(RAW) || slice.starts_with(ZSTD_MAGIC),
        "unknown blob format {key}"
    );
    Ok(())
}

pub(crate) enum BlobCheck {
    Ok,
    Missing,
    SizeMismatch,
    Corrupt,
    TransientIo(io::Error),
}

fn classify_blob_io_err(err: io::Error) -> BlobCheck {
    if matches!(
        err.kind(),
        io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
    ) {
        return BlobCheck::Corrupt;
    }
    let msg = err.to_string().to_ascii_lowercase();
    let transient = matches!(
        err.kind(),
        io::ErrorKind::OutOfMemory
            | io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::TimedOut
    ) || err.raw_os_error().is_some()
        || msg.contains("allocation error")
        || msg.contains("not enough memory")
        || msg.contains("out of memory");
    if transient {
        BlobCheck::TransientIo(err)
    } else {
        BlobCheck::Corrupt
    }
}

fn hash_stream_checked(input: &mut impl Read) -> Result<(String, u64), BlobCheck> {
    let mut hash = Sha256::new();
    let mut buf = vec![0u8; LARGE_IO_BUF];
    let mut total = 0u64;
    loop {
        match input.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                total = total.checked_add(n as u64).ok_or(BlobCheck::Corrupt)?;
                hash.update(&buf[..n]);
            }
            Err(err) => return Err(classify_blob_io_err(err)),
        }
    }
    Ok((hex::encode(hash.finalize()), total))
}

pub(crate) fn verify_detailed(dir: &Path, key: &str, expected_size: u64) -> BlobCheck {
    if !valid_key(key) {
        return BlobCheck::Corrupt;
    }
    let file = match open_regular_read(&dir.join(key)) {
        Ok(file) => file,
        Err(err) => {
            if let Some(io_err) = err.chain().find_map(|c| c.downcast_ref::<io::Error>()) {
                return if io_err.kind() == io::ErrorKind::NotFound {
                    BlobCheck::Missing
                } else {
                    BlobCheck::TransientIo(io::Error::new(io_err.kind(), io_err.to_string()))
                };
            }
            return BlobCheck::Corrupt;
        }
    };
    match single_link(&file) {
        Ok(true) => {}
        Ok(false) => return BlobCheck::Corrupt,
        Err(err) => {
            return match err.chain().find_map(|c| c.downcast_ref::<io::Error>()) {
                Some(io_err) => {
                    BlobCheck::TransientIo(io::Error::new(io_err.kind(), io_err.to_string()))
                }
                None => BlobCheck::Corrupt,
            };
        }
    }
    let mut reader = BufReader::with_capacity(
        if expected_size >= 131_072 {
            131_072
        } else {
            8192
        },
        file,
    );
    let header = match reader.fill_buf() {
        Ok(header) => header,
        Err(err) => return BlobCheck::TransientIo(err),
    };
    let result = if header.starts_with(RAW) {
        reader.consume(RAW.len());
        hash_stream_checked(&mut reader)
    } else if header.starts_with(ZSTD_MAGIC) {
        let mut decoder = match zstd::stream::read::Decoder::with_buffer(&mut reader) {
            Ok(dec) => dec.single_frame(),
            Err(err) => return classify_blob_io_err(err),
        };
        if let Err(err) = decoder.window_log_max(27) {
            return classify_blob_io_err(err);
        }
        hash_stream_checked(&mut decoder)
    } else {
        return BlobCheck::Corrupt;
    };
    let (digest, actual_size) = match result {
        Ok(val) => val,
        Err(status) => return status,
    };
    if digest != key {
        return BlobCheck::Corrupt;
    }
    match reader.fill_buf() {
        Ok(rem) if !rem.is_empty() => return BlobCheck::Corrupt,
        Ok(_) => {}
        Err(err) => return BlobCheck::TransientIo(err),
    }
    if actual_size != expected_size {
        BlobCheck::SizeMismatch
    } else {
        BlobCheck::Ok
    }
}

pub(crate) fn verify(dir: &Path, key: &str, size: u64) -> Result<()> {
    decode(dir, key, size, &mut io::sink())
}

fn decode(dir: &Path, key: &str, size: u64, output: &mut impl Write) -> Result<()> {
    ensure!(valid_key(key), "invalid blob key");
    let file = open_regular_read(&dir.join(key))?;
    ensure!(single_link(&file)?, "hard-linked blob {key}");
    let mut reader = BufReader::with_capacity(if size >= 131_072 { 131_072 } else { 8192 }, file);
    let header = reader.fill_buf()?;
    let digest = if header.starts_with(RAW) {
        reader.consume(RAW.len());
        copy_hashed(&mut reader, output, size)
    } else {
        ensure!(header.starts_with(ZSTD_MAGIC), "unknown blob format {key}");
        let mut decoder = zstd::stream::read::Decoder::with_buffer(&mut reader)?.single_frame();
        decoder.window_log_max(27)?;
        copy_hashed(&mut decoder, output, size)
    }
    .with_context(|| format!("decompress blob {key}"))?;
    ensure!(digest == key, "digest mismatch for blob {key}");
    ensure!(reader.fill_buf()?.is_empty(), "trailing data in blob {key}");
    Ok(())
}

fn copy_hashed(input: &mut impl Read, output: &mut impl Write, left: u64) -> Result<String> {
    if left == 0 {
        let mut trail = [0u8; 1];
        ensure!(input.read(&mut trail)? == 0, "file exceeds expected size");
        return Ok(hex::encode(Sha256::new().finalize()));
    }
    if left <= SMALL_IO_BUF as u64 {
        let mut buf = [0u8; SMALL_IO_BUF];
        copy_hashed_with_buf(input, output, left, &mut buf)
    } else {
        let buf_len = usize::try_from(left)
            .unwrap_or(LARGE_IO_BUF)
            .min(LARGE_IO_BUF);
        let mut buf = vec![0u8; buf_len];
        copy_hashed_with_buf(input, output, left, &mut buf)
    }
}

fn copy_hashed_with_buf(
    input: &mut impl Read,
    output: &mut impl Write,
    mut left: u64,
    buf: &mut [u8],
) -> Result<String> {
    let mut hash = Sha256::new();
    while left != 0 {
        let n = left.min(buf.len() as u64) as usize;
        input.read_exact(&mut buf[..n])?;
        hash.update(&buf[..n]);
        output.write_all(&buf[..n])?;
        left -= n as u64;
    }
    ensure!(
        input.read(&mut buf[..1])? == 0,
        "file exceeds expected size"
    );
    Ok(hex::encode(hash.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_zstd(data: &[u8]) -> Result<Vec<u8>> {
        let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), 1)?;
        encoder.include_checksum(true)?;
        encoder.write_all(data)?;
        Ok(encoder.finish()?)
    }

    #[test]
    fn publish_file_round_trips_falls_back_to_raw_and_rejects_corrupt_existing() -> Result<()> {
        let root = tempfile::tempdir()?;
        let dir = root.path();
        let source = dir.join("source");
        let dest = dir.join("dest");

        let compressible = vec![9u8; 65_536];
        fs::write(&source, &compressible)?;
        let key = publish_file(dir, &source, compressible.len() as u64)?;
        assert!(fs::read(dir.join(&key))?.starts_with(ZSTD_MAGIC));
        restore(dir, &key, compressible.len() as u64, &dest)?;
        assert_eq!(fs::read(&dest)?, compressible);

        fs::write(dir.join(&key), b"corrupt")?;
        assert!(publish_file(dir, &source, compressible.len() as u64).is_err());

        let small = b"tiny".to_vec();
        fs::write(&source, &small)?;
        let raw_key = publish_file(dir, &source, small.len() as u64)?;
        assert!(fs::read(dir.join(&raw_key))?.starts_with(RAW));
        Ok(())
    }

    #[test]
    fn zstd_and_raw_reject_truncation_and_trailing_frames() -> Result<()> {
        for (data, magic) in [(vec![2; 65536], ZSTD_MAGIC), (b"small".to_vec(), RAW)] {
            let root = tempfile::tempdir()?;
            let dir = root.path();
            let source = dir.join("source");
            fs::write(&source, &data)?;
            let size = data.len() as u64;
            let key = digest(&source, size)?;
            publish(dir, &source, &key, size)?;
            let path = dir.join(&key);
            let bytes = fs::read(&path)?;
            assert!(bytes.starts_with(magic));
            fs::remove_file(&source)?;
            publish(dir, &source, &key, size)?;
            restore(dir, &key, size, &source)?;
            assert_eq!(fs::read(&source)?, data);
            fs::write(&path, &bytes[..bytes.len() - 1])?;
            assert!(verify(dir, &key, size).is_err());
            fs::write(&path, bytes.repeat(2))?;
            assert!(verify(dir, &key, size).is_err());
        }
        Ok(())
    }

    #[test]
    fn clean_only_owned_staging_files() -> Result<()> {
        let root = tempfile::tempdir()?;
        let dir = root.path();
        let stale = dir.join(format!("{TEMP}123456789abc"));
        let other = dir.join(format!("{TEMP}other"));
        fs::write(&stale, "partial")?;
        fs::write(&other, "keep")?;
        cleanup_temps(dir)?;
        assert!(!stale.exists());
        assert!(other.exists());
        Ok(())
    }

    #[test]
    fn round_trip_and_reuse_without_overwrite() -> Result<()> {
        let root = tempfile::tempdir()?;
        let dir = root.path();
        let source = dir.join("source");
        let dest = dir.join("dest");
        for data in [vec![], vec![42; 128 * 1024], vec![7; 65_537]] {
            fs::write(&source, &data)?;
            let size = data.len() as u64;
            let key = store(dir, &source)?;
            assert_eq!(key, hex::encode(Sha256::digest(&data)));
            assert_eq!(fs::read(&source)?, data);
            assert_eq!(store(dir, &source)?, key);
            verify(dir, &key, size)?;
            restore(dir, &key, size, &dest)?;
            assert_eq!(fs::read(&dest)?, data);
            fs::write(&dest, b"keep")?;
            assert!(restore(dir, &key, size, &dest).is_err());
            assert_eq!(fs::read(&dest)?, b"keep");
            fs::remove_file(&dest)?;
        }
        Ok(())
    }

    #[test]
    fn rejects_corruption_without_replacing_or_publishing_files() -> Result<()> {
        let root = tempfile::tempdir()?;
        let dir = root.path();
        let source = dir.join("source");
        let dest = dir.join("dest");
        let payload = vec![b'a'; 4096];
        fs::write(&source, &payload)?;
        let key = store(dir, &source)?;
        let blob = dir.join(&key);
        let original = fs::read(&blob)?;
        let other = encode_zstd(&vec![b'x'; 4096])?;
        let mut bad_checksum = encode_zstd(&payload)?;
        let last = bad_checksum.len() - 1;
        bad_checksum[last] ^= 1;
        for bytes in [
            other,
            bad_checksum,
            original[..original.len() - 1].to_vec(),
            original.repeat(2),
            b"\x1f\x8bnot-supported".to_vec(),
        ] {
            fs::write(&blob, &bytes)?;
            assert!(verify(dir, &key, payload.len() as u64).is_err());
            assert!(restore(dir, &key, payload.len() as u64, &dest).is_err());
            assert!(store(dir, &source).is_err());
            assert_eq!(fs::read(&blob)?, bytes);
            assert_eq!(fs::read_dir(dir)?.count(), 2);
            assert!(!dest.try_exists()?);
        }
        Ok(())
    }

    #[test]
    fn rejects_wrong_sizes_and_noncanonical_keys() -> Result<()> {
        let root = tempfile::tempdir()?;
        let dir = root.path();
        let source = dir.join("source");
        fs::write(&source, vec![0; 1 << 20])?;
        let key = store(dir, &source)?;
        let mut output = Vec::new();
        assert!(decode(dir, &key, 7, &mut output).is_err());
        assert_eq!(output.len(), 7);
        assert!(verify(dir, &key, u64::MAX).is_err());
        for invalid in [
            key.to_uppercase(),
            format!("../{key}"),
            "g".repeat(64),
            String::new(),
        ] {
            let err = verify(dir, &invalid, 1 << 20).unwrap_err();
            assert_eq!(err.to_string(), "invalid blob key");
        }
        Ok(())
    }

    #[test]
    fn rejects_linked_blobs() -> Result<()> {
        let root = tempfile::tempdir()?;
        let dir = root.path();
        let source = dir.join("source");
        fs::write(&source, b"abc")?;
        let key = store(dir, &source)?;
        let blob = dir.join(&key);
        let alias = dir.join("alias");
        fs::hard_link(&blob, &alias)?;
        assert!(verify(dir, &key, 3).is_err());
        assert!(store(dir, &source).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            fs::remove_file(&blob)?;
            symlink(&alias, &blob)?;
            assert!(verify(dir, &key, 3).is_err());
            assert!(store(dir, &blob).is_err());
            fs::remove_file(&blob)?;
            fs::rename(&alias, &blob)?;
            symlink(dir.join("missing"), &alias)?;
            assert!(restore(dir, &key, 3, &alias).is_err());
            assert!(alias.is_symlink());
        }
        Ok(())
    }

    #[test]
    fn quick_verify_accepts_valid_blobs_and_rejects_corrupt_headers() -> Result<()> {
        let root = tempfile::tempdir()?;
        let dir = root.path();
        let source = dir.join("source");
        fs::write(&source, vec![7u8; 65_536])?;
        let zstd_key = store(dir, &source)?;
        quick_verify(dir, &zstd_key)?;

        fs::write(&source, b"tiny")?;
        let raw_key = store(dir, &source)?;
        quick_verify(dir, &raw_key)?;

        fs::write(dir.join(&raw_key), b"bad-hdr!")?;
        assert!(quick_verify(dir, &raw_key).is_err());
        assert!(quick_verify(dir, "invalid").is_err());
        Ok(())
    }

    #[test]
    fn verify_detailed_distinguishes_ok_missing_size_mismatch_and_corrupt() -> Result<()> {
        let root = tempfile::tempdir()?;
        let dir = root.path();
        let source = dir.join("source");
        fs::write(&source, b"hello world")?;
        let key = store(dir, &source)?;
        assert!(matches!(verify_detailed(dir, &key, 11), BlobCheck::Ok));
        assert!(matches!(
            verify_detailed(dir, &key, 99),
            BlobCheck::SizeMismatch
        ));
        assert!(matches!(
            verify_detailed(dir, &"0".repeat(64), 11),
            BlobCheck::Missing
        ));
        fs::write(dir.join(&key), b"DyRaw01\0corrupted!!")?;
        assert!(matches!(verify_detailed(dir, &key, 11), BlobCheck::Corrupt));
        Ok(())
    }

    #[test]
    fn classify_blob_io_err_distinguishes_window_limit_from_oom() {
        assert!(matches!(
            classify_blob_io_err(io::Error::other(
                "Frame requires too much memory for decoding"
            )),
            BlobCheck::Corrupt
        ));
        assert!(matches!(
            classify_blob_io_err(io::Error::other("Allocation error : not enough memory")),
            BlobCheck::TransientIo(_)
        ));
        assert!(matches!(
            classify_blob_io_err(io::Error::new(io::ErrorKind::OutOfMemory, "oom")),
            BlobCheck::TransientIo(_)
        ));
        assert!(matches!(
            classify_blob_io_err(io::Error::new(io::ErrorKind::InvalidData, "bad frame")),
            BlobCheck::Corrupt
        ));
    }

    #[test]
    fn restore_with_scratch_checks_checksum_raw_and_no_checksum_frames() -> Result<()> {
        let root = tempfile::tempdir()?;
        let dir = root.path();
        let source = dir.join("source");
        let dest = dir.join("dest");
        let mut scratch = RestoreScratch::new()?;

        let payload = vec![0x5Au8; 65_536];
        fs::write(&source, &payload)?;
        let zkey = store(dir, &source)?;
        restore_with_scratch(dir, &zkey, payload.len() as u64, &dest, &mut scratch, false)?;
        assert_eq!(fs::read(&dest)?, payload);
        fs::remove_file(&dest)?;

        let mut no_chk = zstd::stream::write::Encoder::new(Vec::new(), 1)?;
        no_chk.include_checksum(false)?;
        no_chk.write_all(&payload)?;
        let no_chk_bytes = no_chk.finish()?;
        let wrong_key = hex::encode(Sha256::digest(vec![0x11u8; payload.len()]));
        fs::write(dir.join(&wrong_key), &no_chk_bytes)?;
        assert!(
            restore_with_scratch(
                dir,
                &wrong_key,
                payload.len() as u64,
                &dest,
                &mut scratch,
                false,
            )
            .is_err()
        );
        assert!(!dest.exists());

        let mut bad_zstd = fs::read(dir.join(&zkey))?;
        let last = bad_zstd.len() - 1;
        bad_zstd[last] ^= 0xFF;
        fs::write(dir.join(&zkey), &bad_zstd)?;
        assert!(
            restore_with_scratch(dir, &zkey, payload.len() as u64, &dest, &mut scratch, false)
                .is_err()
        );
        assert!(!dest.exists());

        let small = b"tiny-raw".to_vec();
        fs::write(&source, &small)?;
        let rkey = store(dir, &source)?;
        restore_with_scratch(dir, &rkey, small.len() as u64, &dest, &mut scratch, false)?;
        assert_eq!(fs::read(&dest)?, small);
        fs::remove_file(&dest)?;
        let mut bad_raw = fs::read(dir.join(&rkey))?;
        bad_raw[RAW.len()] ^= 1;
        fs::write(dir.join(&rkey), &bad_raw)?;
        assert!(
            restore_with_scratch(dir, &rkey, small.len() as u64, &dest, &mut scratch, false)
                .is_err()
        );
        Ok(())
    }
}
