//! 배포물 안 LZ4·zstd 풀기: LZ4 블록(Unity 번들의 칸), LZ4 프레임(.lz4), zstd 프레임(.zst, 이어 붙인 프레임·건너뛰는
//! 프레임 포함).
//!
//! 압축 폭탄 막기(펼친 크기 상한)는 부르는 쪽(Python `artifact_engine`)이 한다. 블록은 펼친 크기를 미리 받으므로 그 크기를
//! 넘게 쓰지 않는다. 풀지 못하면 고정 코드 `ARTIFACT_UNPACK_FAILED` 하나만 낸다(입력·위치는 오류에 넣지 않는다).

use std::io::{self, Read};

use ruzstd::decoding::{FrameDecoder, StreamingDecoder};

pub const FAILED: &str = "ARTIFACT_UNPACK_FAILED";

/// 압축된 쪽 읽개(꼴을 하나로 두어 프레임을 이어 풀 때 앞에서 읽은 바이트를 되붙일 수 있게)
pub type Source = Box<dyn Read + Send>;

/// LZ4 블록 하나를 정확히 `size` 바이트로 푼다(안전한 디코더, 크기가 다르면 실패)
pub fn lz4_block(data: &[u8], size: usize) -> Result<Vec<u8>, &'static str> {
    match lz4_flex::block::decompress(data, size) {
        Ok(out) if out.len() == size => Ok(out),
        _ => Err(FAILED),
    }
}

/// 흘려 푸는 읽개: 압축된 쪽은 `Source`에서 필요할 때마다 읽는다
pub enum Unpacker {
    Lz4(Box<lz4_flex::frame::FrameDecoder<Source>>),
    Zstd(Option<Box<StreamingDecoder<Source, FrameDecoder>>>),
}

fn read_full(source: &mut Source, buffer: &mut [u8]) -> Result<usize, &'static str> {
    let mut done = 0;
    while done < buffer.len() {
        match source.read(&mut buffer[done..]) {
            Ok(0) => break,
            Ok(count) => done += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return Err(FAILED),
        }
    }
    Ok(done)
}

/// 다음 zstd 프레임의 디코더(건너뛰는 프레임 0x184D2A50~5F는 넘긴다), 입력이 끝났으면 None
fn next_frame(
    mut source: Source,
) -> Result<Option<Box<StreamingDecoder<Source, FrameDecoder>>>, &'static str> {
    loop {
        let mut magic = [0u8; 4];
        match read_full(&mut source, &mut magic)? {
            0 => return Ok(None),
            4 => {}
            _ => return Err(FAILED),
        }
        if (0x184D_2A50..=0x184D_2A5F).contains(&u32::from_le_bytes(magic)) {
            let mut size = [0u8; 4];
            if read_full(&mut source, &mut size)? < 4 {
                return Err(FAILED);
            }
            let length = u64::from(u32::from_le_bytes(size));
            if io::copy(&mut (&mut source).take(length), &mut io::sink()).map_err(|_| FAILED)?
                != length
            {
                return Err(FAILED);
            }
            continue;
        }
        let joined: Source = Box::new(io::Cursor::new(magic).chain(source));
        return StreamingDecoder::new(joined)
            .map(|decoder| Some(Box::new(decoder)))
            .map_err(|_| FAILED);
    }
}

impl Unpacker {
    /// `kind`는 "lz4"(LZ4 프레임) 또는 "zstd"
    pub fn new(kind: &str, source: Source) -> Result<Self, &'static str> {
        match kind {
            "lz4" => Ok(Self::Lz4(Box::new(lz4_flex::frame::FrameDecoder::new(
                source,
            )))),
            "zstd" => next_frame(source).map(Self::Zstd),
            _ => Err(FAILED),
        }
    }

    /// 최대 `buffer.len()` 바이트를 푼다. 0이면 끝
    pub fn read(&mut self, buffer: &mut [u8]) -> Result<usize, &'static str> {
        match self {
            Self::Lz4(decoder) => decoder.read(buffer).map_err(|_| FAILED),
            Self::Zstd(slot) => loop {
                let Some(decoder) = slot.as_mut() else {
                    return Ok(0);
                };
                let count = decoder.read(buffer).map_err(|_| FAILED)?;
                if count > 0 || buffer.is_empty() {
                    return Ok(count);
                }
                // 프레임 하나가 끝났다: 뒤에 이어 붙인 프레임이 있으면 그것도 푼다
                let finished = slot.take().ok_or(FAILED)?;
                *slot = next_frame(finished.into_inner())?;
            },
        }
    }
}
