use crate::fs_util::{
    is_plain_path, open_blob_read, open_regular_read, persist_noclobber_with_retry,
    preallocate_file, single_link, valid_key,
};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Seek, Write};
use std::path::Path;
use zstd::stream::raw::{CParameter, DParameter, InBuffer, Operation, OutBuffer};

const RAW: &[u8] = b"DyRaw01\0";
const ZSTD_MAGIC: &[u8] = &[0x28, 0xb5, 0x2f, 0xfd];
const TEMP: &str = ".dyrust-blob-";
const TEMP_OWNER_SUFFIX: &str = ".owner";
const SMALL_IO_BUF: usize = 16 * 1024;
const LARGE_IO_BUF: usize = 128 * 1024;
const ZSTD_CONTENT_CHECKSUM_FLAG: u8 = 0x04;

#[derive(Debug)]
pub(crate) struct BlobDecodeError(pub(crate) String);

impl std::fmt::Display for BlobDecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BlobDecodeError {}

fn create_blob_temp(dir: &Path) -> Result<tempfile::NamedTempFile> {
    Ok(tempfile::Builder::new()
        .prefix(TEMP)
        .rand_bytes(12)
        .tempfile_in(dir)?)
}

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

pub(crate) struct PackScratch {
    encoder: zstd::stream::raw::Encoder<'static>,
    in_buf: Vec<u8>,
    out_buf: Vec<u8>,
    zstd_buf: Vec<u8>,
}

impl PackScratch {
    pub(crate) fn new() -> Result<Self> {
        let mut encoder = zstd::stream::raw::Encoder::new(1)?;
        encoder.set_parameter(CParameter::ChecksumFlag(true))?;
        Ok(Self {
            encoder,
            in_buf: vec![0u8; LARGE_IO_BUF],
            out_buf: vec![0u8; LARGE_IO_BUF],
            zstd_buf: Vec::with_capacity(LARGE_IO_BUF),
        })
    }
}

fn is_blob_temp_name(name: &str) -> bool {
    name.strip_prefix(TEMP)
        .is_some_and(|s| s.len() == 12 && s.bytes().all(|b| b.is_ascii_alphanumeric()))
}

pub(crate) fn cleanup_temps(dir: &Path) -> Result<()> {
    for item in fs::read_dir(dir)? {
        let item = item?;
        let fname = item.file_name();
        let Some(name_str) = fname.to_str() else {
            continue;
        };
        let is_temp = is_blob_temp_name(name_str);
        let is_owner = name_str
            .strip_suffix(TEMP_OWNER_SUFFIX)
            .is_some_and(is_blob_temp_name);
        if !is_temp && !is_owner {
            continue;
        }
        let path = item.path();
        let Ok(meta) = path.symlink_metadata() else {
            continue;
        };
        if !is_plain_path(&path, &meta) || !meta.is_file() {
            continue;
        }
        if let Err(err) = fs::remove_file(&path)
            && err.kind() != io::ErrorKind::NotFound
        {
            crate::fs_util::debug_log(
                "blob",
                format!("failed to clean temp file {}: {err}", path.display()),
            );
        }
    }
    Ok(())
}

pub(crate) fn digest(source: &Path, size: u64) -> Result<String> {
    copy_hashed(&mut open_regular_read(source)?, &mut io::sink(), size)
}

#[cfg(test)]
pub(crate) fn store(dir: &Path, source: &Path) -> Result<String> {
    let size = crate::fs_util::ensure_regular(source)?.len();
    publish_file(dir, source, size)
}

#[cfg(test)]
pub(crate) fn publish_file(dir: &Path, source: &Path, size: u64) -> Result<String> {
    let mut scratch = PackScratch::new()?;
    publish_file_with_scratch(dir, source, size, &mut scratch, true)
}

pub(crate) fn verify_existing_blob(
    dir: &Path,
    key: &str,
    size: u64,
    full_verify: bool,
) -> Result<()> {
    let force = std::env::var_os("DYRUST_VERIFY_RESTORE").is_some_and(|v| v == "1")
        || std::env::var_os("DYRUST_VERIFY_PACK").is_some_and(|v| v == "1");
    if full_verify || force {
        verify(dir, key, size)
    } else {
        quick_verify_sized(dir, key, size)
    }
}

fn compress_bytes_into(
    encoder: &mut zstd::stream::raw::Encoder<'static>,
    data: &[u8],
    out_buf: &mut [u8],
    dst: &mut Vec<u8>,
) -> Result<()> {
    dst.clear();
    encoder.reinit()?;
    encoder.set_pledged_src_size(Some(data.len() as u64))?;
    let mut in_pos = 0usize;
    while in_pos < data.len() {
        let mut in_wrap = InBuffer::around(&data[in_pos..]);
        let mut out_wrap = OutBuffer::around(out_buf);
        encoder.run(&mut in_wrap, &mut out_wrap)?;
        let read_now = in_wrap.pos();
        let written = out_wrap.pos();
        in_pos += read_now;
        if written > 0 {
            dst.extend_from_slice(&out_wrap.as_slice()[..written]);
        }
        ensure!(read_now > 0 || written > 0, "zstd encoder made no progress");
    }
    loop {
        let mut out_wrap = OutBuffer::around(out_buf);
        let remaining = encoder.finish(&mut out_wrap, true)?;
        let written = out_wrap.pos();
        if written > 0 {
            dst.extend_from_slice(&out_wrap.as_slice()[..written]);
        }
        if remaining == 0 {
            break;
        }
        ensure!(written > 0, "zstd finish made no progress");
    }
    Ok(())
}

pub(crate) fn publish_file_with_scratch(
    dir: &Path,
    source: &Path,
    size: u64,
    scratch: &mut PackScratch,
    verify_existing: bool,
) -> Result<String> {
    let mut input = open_regular_read(source)?;
    if size <= LARGE_IO_BUF as u64 {
        let len = usize::try_from(size).context("buffer size overflow")?;
        input.read_exact(&mut scratch.in_buf[..len])?;
        ensure!(
            input.read(&mut scratch.out_buf[..1])? == 0,
            "source changed while packing {source:?}"
        );
        let data = &scratch.in_buf[..len];
        let key = hex::encode(Sha256::digest(data));
        ensure!(valid_key(&key), "invalid blob key");
        let path = dir.join(&key);
        if path.try_exists()? {
            verify_existing_blob(dir, &key, size, verify_existing)?;
            return Ok(key);
        }
        let use_zstd = if size > 0 {
            compress_bytes_into(
                &mut scratch.encoder,
                data,
                &mut scratch.out_buf,
                &mut scratch.zstd_buf,
            )?;
            (scratch.zstd_buf.len() as u64) < size.saturating_sub(size / 20)
        } else {
            false
        };
        let mut temp = create_blob_temp(dir)?;
        let out = temp.as_file_mut();
        if use_zstd {
            out.write_all(&scratch.zstd_buf)?;
        } else {
            out.write_all(RAW)?;
            out.write_all(data)?;
        }
        out.sync_all()?;
        if !persist_noclobber_with_retry(temp, &path)
            .with_context(|| format!("publish {path:?}"))?
        {
            verify_existing_blob(dir, &key, size, verify_existing)?;
        }
        return Ok(key);
    }

    let mut temp = create_blob_temp(dir)?;
    let out = temp.as_file_mut();
    scratch.encoder.reinit()?;
    scratch.encoder.set_pledged_src_size(Some(size))?;
    let mut hasher = Sha256::new();
    let mut left = size;
    let mut written = 0u64;
    while left != 0 {
        let want = usize::try_from(left)
            .unwrap_or(scratch.in_buf.len())
            .min(scratch.in_buf.len());
        input.read_exact(&mut scratch.in_buf[..want])?;
        hasher.update(&scratch.in_buf[..want]);
        left -= want as u64;
        let mut in_pos = 0usize;
        while in_pos < want {
            let mut in_wrap = InBuffer::around(&scratch.in_buf[in_pos..want]);
            let mut out_wrap = OutBuffer::around(&mut scratch.out_buf);
            scratch.encoder.run(&mut in_wrap, &mut out_wrap)?;
            let read_now = in_wrap.pos();
            let out_n = out_wrap.pos();
            in_pos += read_now;
            if out_n > 0 {
                out.write_all(&scratch.out_buf[..out_n])?;
                written = written.saturating_add(out_n as u64);
            }
            ensure!(read_now > 0 || out_n > 0, "zstd encoder made no progress");
        }
    }
    ensure!(
        input.read(&mut scratch.in_buf[..1])? == 0,
        "source changed while packing {source:?}"
    );
    loop {
        let mut out_wrap = OutBuffer::around(&mut scratch.out_buf);
        let remaining = scratch.encoder.finish(&mut out_wrap, true)?;
        let out_n = out_wrap.pos();
        if out_n > 0 {
            out.write_all(&scratch.out_buf[..out_n])?;
            written = written.saturating_add(out_n as u64);
        }
        if remaining == 0 {
            break;
        }
        ensure!(out_n > 0, "zstd finish made no progress");
    }
    let key = hex::encode(hasher.finalize());
    ensure!(valid_key(&key), "invalid blob key");
    let path = dir.join(&key);
    if path.try_exists()? {
        verify_existing_blob(dir, &key, size, verify_existing)?;
        return Ok(key);
    }
    if written >= size - size / 20 {
        input.rewind()?;
        out.rewind()?;
        out.set_len(0)?;
        out.write_all(RAW)?;
        ensure!(
            copy_hashed_with_buf(&mut input, out, size, &mut scratch.in_buf)? == key,
            "source changed while packing {source:?}"
        );
    }
    out.sync_all()?;
    if !persist_noclobber_with_retry(temp, &path).with_context(|| format!("publish {path:?}"))? {
        verify_existing_blob(dir, &key, size, verify_existing)?;
    }
    Ok(key)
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
    restore_with_scratch(dir, key, size, dest, &mut scratch)
}

pub(crate) fn restore_with_scratch(
    dir: &Path,
    key: &str,
    size: u64,
    dest: &Path,
    scratch: &mut RestoreScratch,
) -> Result<File> {
    let mut file = File::create_new(dest)?;
    let created_id = crate::scan::identity_from_file(dest, &file).ok();
    preallocate_file(&file, size);
    if let Err(err) = decode_with_scratch(dir, key, size, &mut file, scratch) {
        drop(file);
        if let Some(cid) = created_id
            && open_regular_read(dest)
                .ok()
                .and_then(|f| crate::scan::identity_from_file(dest, &f).ok())
                .as_ref()
                == Some(&cid)
        {
            let _ = fs::remove_file(dest);
        }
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
) -> Result<()> {
    if !valid_key(key) {
        return Err(BlobDecodeError("invalid blob key".to_owned()).into());
    }
    let (mut file, _blob_size) =
        open_blob_read(&dir.join(key)).map_err(|err| BlobDecodeError(format!("{err:#}")))?;
    let filled = fill_header(&mut file, &mut scratch.in_buf, RAW.len())
        .map_err(|err| BlobDecodeError(format!("{err:#}")))?;
    let header = &scratch.in_buf[..filled];
    if header.starts_with(RAW) {
        let mut hasher = Sha256::new();
        let mut left = size;
        let prefilled = &scratch.in_buf[RAW.len()..filled];
        if !prefilled.is_empty() {
            if prefilled.len() as u64 > left {
                return Err(BlobDecodeError("file exceeds expected size".to_owned()).into());
            }
            hasher.update(prefilled);
            output.write_all(prefilled)?;
            left -= prefilled.len() as u64;
        }
        while left != 0 {
            let want = usize::try_from(left)
                .unwrap_or(scratch.in_buf.len())
                .min(scratch.in_buf.len());
            let n = file
                .read(&mut scratch.in_buf[..want])
                .map_err(|err| BlobDecodeError(format!("{err:#}")))?;
            if n == 0 {
                return Err(BlobDecodeError(format!("unexpected eof in blob {key}")).into());
            }
            hasher.update(&scratch.in_buf[..n]);
            output.write_all(&scratch.in_buf[..n])?;
            left -= n as u64;
        }
        if file
            .read(&mut scratch.in_buf[..1])
            .map_err(|err| BlobDecodeError(format!("{err:#}")))?
            != 0
        {
            return Err(BlobDecodeError(format!("trailing data in blob {key}")).into());
        }
        if hex::encode(hasher.finalize()) != key {
            return Err(BlobDecodeError(format!("digest mismatch for blob {key}")).into());
        }
        return Ok(());
    }
    if filled < 5 || !header.starts_with(ZSTD_MAGIC) {
        return Err(BlobDecodeError(format!("unknown blob format {key}")).into());
    }
    scratch
        .decoder
        .reinit()
        .map_err(|err| BlobDecodeError(format!("{err:#}")))?;
    let mut hasher = Sha256::new();
    let mut in_pos = 0usize;
    let mut in_len = filled;
    let mut total = 0u64;
    let mut finished = false;
    loop {
        if in_pos == in_len {
            in_len = file
                .read(&mut scratch.in_buf)
                .map_err(|err| BlobDecodeError(format!("{err:#}")))?;
            in_pos = 0;
        }
        let mut in_buf = InBuffer::around(&scratch.in_buf[in_pos..in_len]);
        let mut out_buf = OutBuffer::around(&mut scratch.out_buf);
        let remaining = scratch
            .decoder
            .run(&mut in_buf, &mut out_buf)
            .map_err(|err| BlobDecodeError(format!("decompress blob {key}: {err:#}")))?;
        let read_now = in_buf.pos();
        let written = out_buf.pos();
        in_pos += read_now;
        if written > 0 {
            total = total
                .checked_add(written as u64)
                .ok_or_else(|| BlobDecodeError("file exceeds expected size".to_owned()))?;
            if total > size {
                return Err(BlobDecodeError("file exceeds expected size".to_owned()).into());
            }
            hasher.update(&scratch.out_buf[..written]);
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
    if !finished {
        return Err(BlobDecodeError(format!("incomplete zstd frame in blob {key}")).into());
    }
    if total != size {
        return Err(BlobDecodeError(format!("size mismatch for blob {key}")).into());
    }
    if in_pos != in_len
        || file
            .read(&mut scratch.in_buf[..1])
            .map_err(|err| BlobDecodeError(format!("{err:#}")))?
            != 0
    {
        return Err(BlobDecodeError(format!("trailing data in blob {key}")).into());
    }
    if hex::encode(hasher.finalize()) != key {
        return Err(BlobDecodeError(format!("digest mismatch for blob {key}")).into());
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn quick_verify(dir: &Path, key: &str) -> Result<()> {
    ensure!(valid_key(key), "invalid blob key");
    let mut file = open_regular_read(&dir.join(key))?;
    ensure!(single_link(&file)?, "hard-linked blob {key}");
    let mut header = [0u8; 8];
    let read = fill_header(&mut file, &mut header, RAW.len())?;
    let slice = &header[..read];
    ensure!(read >= RAW.len(), "truncated blob {key}");
    ensure!(
        slice.starts_with(RAW) || slice.starts_with(ZSTD_MAGIC),
        "unknown blob format {key}"
    );
    Ok(())
}

fn open_published_blob(dir: &Path, key: &str) -> Result<File> {
    let path = dir.join(key);
    let delays = [1u64, 2, 5, 10, 20, 40];
    let mut file = open_regular_read(&path)?;
    for attempt in 0..=delays.len() {
        let nlink = crate::fs_util::file_link_count(&file)?;
        match nlink {
            1 => return Ok(file),
            2 if attempt < delays.len() => {
                std::thread::sleep(std::time::Duration::from_millis(delays[attempt]));
                file = open_regular_read(&path)?;
            }
            _ => anyhow::bail!("hard-linked blob {key}"),
        }
    }
    anyhow::bail!("hard-linked blob {key}");
}

pub(crate) fn quick_verify_sized(dir: &Path, key: &str, expected_size: u64) -> Result<()> {
    ensure!(valid_key(key), "invalid blob key");
    let mut file = open_published_blob(dir, key)?;
    let mut header = [0u8; 18];
    let read = fill_header(&mut file, &mut header, 18)?;
    let slice = &header[..read];
    ensure!(read >= RAW.len(), "truncated blob {key}");
    if slice.starts_with(RAW) {
        let expected_len = (RAW.len() as u64)
            .checked_add(expected_size)
            .context("size overflow")?;
        ensure!(
            file.metadata()?.len() == expected_len,
            "size mismatch for raw blob {key}"
        );
        return Ok(());
    }
    ensure!(slice.starts_with(ZSTD_MAGIC), "unknown blob format {key}");
    let content_size = zstd::zstd_safe::get_frame_content_size(slice)
        .map_err(|_| anyhow::anyhow!("corrupt or truncated zstd header in blob {key}"))?;
    if let Some(actual) = content_size {
        ensure!(actual == expected_size, "size mismatch for zstd blob {key}");
    }
    let fhd = slice[4];
    let fcs_flag = fhd >> 6;
    let single_segment = (fhd & 0x20) != 0;
    let has_checksum = (fhd & ZSTD_CONTENT_CHECKSUM_FLAG) != 0;
    let dict_flag = fhd & 0x03;
    let fcs_bytes = match (fcs_flag, single_segment) {
        (0, false) => 0,
        (0, true) => 1,
        (1, _) => 2,
        (2, _) => 4,
        _ => 8,
    };
    let win_bytes = usize::from(!single_segment);
    let dict_bytes = match dict_flag {
        0 => 0,
        1 => 1,
        2 => 2,
        _ => 4,
    };
    let min_frame_bytes = 5
        + win_bytes
        + dict_bytes
        + fcs_bytes
        + 3
        + usize::from(expected_size > 0)
        + if has_checksum { 4 } else { 0 };
    ensure!(
        file.metadata()?.len() >= min_frame_bytes as u64,
        "truncated zstd blob {key}"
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
    let file = open_published_blob(dir, key)?;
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
        let n = usize::try_from(left).unwrap_or(buf.len()).min(buf.len());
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
    fn clean_only_staging_files() -> Result<()> {
        let root = tempfile::tempdir()?;
        let dir = root.path();
        let temp_file = dir.join(format!("{TEMP}123456789abc"));
        let owner_file = dir.join(format!("{TEMP}123456789abc{TEMP_OWNER_SUFFIX}"));
        let other = dir.join(format!("{TEMP}other"));
        fs::write(&temp_file, "temp")?;
        fs::write(&owner_file, "owner")?;
        fs::write(&other, "keep")?;
        cleanup_temps(dir)?;
        assert!(!temp_file.exists());
        assert!(!owner_file.exists());
        assert_eq!(fs::read(&other)?, b"keep");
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
        restore_with_scratch(dir, &zkey, payload.len() as u64, &dest, &mut scratch)?;
        assert_eq!(fs::read(&dest)?, payload);
        fs::remove_file(&dest)?;

        let mut no_chk = zstd::stream::write::Encoder::new(Vec::new(), 1)?;
        no_chk.include_checksum(false)?;
        no_chk.write_all(&payload)?;
        let no_chk_bytes = no_chk.finish()?;
        let wrong_key = hex::encode(Sha256::digest(vec![0x11u8; payload.len()]));
        fs::write(dir.join(&wrong_key), &no_chk_bytes)?;
        assert!(
            restore_with_scratch(dir, &wrong_key, payload.len() as u64, &dest, &mut scratch,)
                .is_err()
        );
        assert!(!dest.exists());

        let mut with_chk = zstd::stream::write::Encoder::new(Vec::new(), 1)?;
        with_chk.include_checksum(true)?;
        with_chk.write_all(&payload)?;
        let with_chk_bytes = with_chk.finish()?;
        let wrong_chk_key = hex::encode(Sha256::digest(vec![0x22u8; payload.len()]));
        fs::write(dir.join(&wrong_chk_key), &with_chk_bytes)?;
        assert!(
            restore_with_scratch(
                dir,
                &wrong_chk_key,
                payload.len() as u64,
                &dest,
                &mut scratch,
            )
            .is_err()
        );
        assert!(!dest.exists());

        let mut bad_zstd = fs::read(dir.join(&zkey))?;
        let last = bad_zstd.len() - 1;
        bad_zstd[last] ^= 0xFF;
        fs::write(dir.join(&zkey), &bad_zstd)?;
        assert!(
            restore_with_scratch(dir, &zkey, payload.len() as u64, &dest, &mut scratch).is_err()
        );
        assert!(!dest.exists());

        let small = b"tiny-raw".to_vec();
        fs::write(&source, &small)?;
        let rkey = store(dir, &source)?;
        restore_with_scratch(dir, &rkey, small.len() as u64, &dest, &mut scratch)?;
        assert_eq!(fs::read(&dest)?, small);
        fs::remove_file(&dest)?;
        let mut bad_raw = fs::read(dir.join(&rkey))?;
        bad_raw[RAW.len()] ^= 1;
        fs::write(dir.join(&rkey), &bad_raw)?;
        assert!(restore_with_scratch(dir, &rkey, small.len() as u64, &dest, &mut scratch).is_err());
        Ok(())
    }

    #[test]
    fn pack_scratch_reuses_encoder_for_small_large_raw_and_checks_sized_quick_verify() -> Result<()>
    {
        let root = tempfile::tempdir()?;
        let dir = root.path();
        let source = dir.join("source");
        let dest = dir.join("dest");
        let mut pack_scratch = PackScratch::new()?;
        let mut restore_scratch = RestoreScratch::new()?;

        let mut rng_state = 0x9e37_79b9_7f4a_7c15u64;
        let incompressible: Vec<u8> = (0..(192 * 1024))
            .map(|_| {
                rng_state ^= rng_state << 13;
                rng_state ^= rng_state >> 7;
                rng_state ^= rng_state << 17;
                (rng_state & 0xFF) as u8
            })
            .collect();
        let cases: Vec<Vec<u8>> = vec![
            vec![],
            b"tiny-raw".to_vec(),
            vec![0x5Au8; 100 * 1024],
            vec![0x3Cu8; 256 * 1024],
            incompressible,
        ];
        for data in &cases {
            fs::write(&source, data)?;
            let size = data.len() as u64;
            let key = publish_file_with_scratch(dir, &source, size, &mut pack_scratch, false)?;
            assert_eq!(key, hex::encode(Sha256::digest(data)));
            quick_verify_sized(dir, &key, size)?;
            let dup = publish_file_with_scratch(dir, &source, size, &mut pack_scratch, false)?;
            assert_eq!(dup, key);
            restore_with_scratch(dir, &key, size, &dest, &mut restore_scratch)?;
            assert_eq!(fs::read(&dest)?, *data);
            fs::remove_file(&dest)?;
        }

        let small = b"size-check".to_vec();
        fs::write(&source, &small)?;
        let rkey =
            publish_file_with_scratch(dir, &source, small.len() as u64, &mut pack_scratch, false)?;
        assert!(quick_verify_sized(dir, &rkey, small.len() as u64).is_ok());
        assert!(quick_verify_sized(dir, &rkey, small.len() as u64 + 1).is_err());

        let zstd_data = vec![0x5Au8; 100 * 1024];
        fs::write(&source, &zstd_data)?;
        let zkey = publish_file_with_scratch(
            dir,
            &source,
            zstd_data.len() as u64,
            &mut pack_scratch,
            false,
        )?;
        let raw_blob = fs::read(dir.join(&zkey))?;
        assert!(raw_blob.starts_with(ZSTD_MAGIC));
        assert_ne!(raw_blob[4] & ZSTD_CONTENT_CHECKSUM_FLAG, 0);
        assert!(quick_verify_sized(dir, &zkey, zstd_data.len() as u64 + 1).is_err());
        let trunc_key = hex::encode(Sha256::digest(b"trunc-zstd-header"));
        fs::write(dir.join(&trunc_key), &raw_blob[..8])?;
        assert!(quick_verify_sized(dir, &trunc_key, zstd_data.len() as u64).is_err());
        let header_only_key = hex::encode(Sha256::digest(b"header-only-zstd"));
        fs::write(dir.join(&header_only_key), &raw_blob[..14])?;
        assert!(quick_verify_sized(dir, &header_only_key, zstd_data.len() as u64).is_err());
        Ok(())
    }

    #[test]
    fn concurrent_duplicate_blob_publication_succeeds_without_hardlink_error() -> Result<()> {
        let root = tempfile::tempdir()?;
        let dir = root.path();
        let src = dir.join("source.bin");
        let threads = 8usize;
        let rounds = 20usize;
        for round in 0..rounds {
            let payload: Vec<u8> = (0..(16 * 1024))
                .map(|i| u8::try_from((i + round * 31) % 251).unwrap())
                .collect();
            fs::write(&src, &payload)?;
            let size = payload.len() as u64;
            let expected_key = hex::encode(Sha256::digest(&payload));
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(threads));
            let results: Vec<Result<String>> = std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(threads);
                for _ in 0..threads {
                    let b = barrier.clone();
                    let s = &src;
                    handles.push(scope.spawn(move || {
                        let mut scratch = PackScratch::new()?;
                        b.wait();
                        publish_file_with_scratch(dir, s, size, &mut scratch, true)
                    }));
                }
                handles
                    .into_iter()
                    .map(|h| {
                        h.join()
                            .map_err(|_| anyhow::anyhow!("concurrent publisher panicked"))?
                    })
                    .collect()
            });
            for res in results {
                assert_eq!(res?, expected_key);
            }
            verify(dir, &expected_key, size)?;
            assert!(single_link(&open_regular_read(&dir.join(&expected_key))?)?);
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn concurrent_duplicate_blob_publication_succeeds_under_hardlink_fallback() -> Result<()> {
        struct FallbackGuard(bool);
        impl Drop for FallbackGuard {
            fn drop(&mut self) {
                crate::fs_util::set_force_unix_noclobber_fallback(self.0);
            }
        }
        let root = tempfile::tempdir()?;
        let dir = root.path();
        let src = dir.join("source.bin");
        let threads = 8usize;
        let rounds = 20usize;
        for round in 0..rounds {
            let payload: Vec<u8> = (0..(16 * 1024))
                .map(|i| u8::try_from((i + round * 37) % 251).unwrap())
                .collect();
            fs::write(&src, &payload)?;
            let size = payload.len() as u64;
            let expected_key = hex::encode(Sha256::digest(&payload));
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(threads));
            let results: Vec<Result<String>> = std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(threads);
                for _ in 0..threads {
                    let b = barrier.clone();
                    let s = &src;
                    handles.push(scope.spawn(move || {
                        let _fb =
                            FallbackGuard(crate::fs_util::set_force_unix_noclobber_fallback(true));
                        let mut scratch = PackScratch::new()?;
                        b.wait();
                        publish_file_with_scratch(dir, s, size, &mut scratch, true)
                    }));
                }
                handles
                    .into_iter()
                    .map(|h| {
                        h.join().map_err(|_| {
                            anyhow::anyhow!("concurrent fallback publisher panicked")
                        })?
                    })
                    .collect()
            });
            for res in results {
                assert_eq!(res?, expected_key);
            }
            verify(dir, &expected_key, size)?;
            assert!(single_link(&open_regular_read(&dir.join(&expected_key))?)?);
        }
        Ok(())
    }
}
