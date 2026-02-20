use crate::{ByteSerializable, DeserializationErrorInternal, SerializationErrorInternal, Source, utils::ToAndFromBytes};

const AES_NONCE_LEN: usize = 12;
type ChunkLenType = u32;

/// Types of encryption/decryption algorithms.\
/// Buffer layout:\
/// Type: 1 Byte\
/// Version: 1 Byte\
/// Type- and version-specific data: Variable length\
#[derive(PartialEq)]
#[derive(Clone)]
pub enum Algorithm {
    AesGcmIncrementingNonce(AesGcmIncrementingNonceVersion)
}

#[derive(PartialEq)]
#[derive(Clone, Copy)]
pub enum AesGcmIncrementingNonceVersion {
	V0 {
		nonce: [u8; AES_NONCE_LEN],
		chunk_len: ChunkLenType
	}
}

impl ByteSerializable for AesGcmIncrementingNonceVersion {
	fn from_source(src: &mut dyn Source<u8>) -> Result<Self, DeserializationErrorInternal> where Self: Sized {
		let mut version_buf = [0u8; 1];
		if let Err(_) = src.fill_buf(&mut version_buf) {
			return Err(DeserializationErrorInternal::InsufficientData);
		};
		match unsafe { version_buf.get_unchecked(0) } {
			0 => {
				let mut buf = [0u8; AES_NONCE_LEN + size_of::<ChunkLenType>()];
				if let Err(_) = src.fill_buf(&mut buf) {
					return Err(DeserializationErrorInternal::InsufficientData);
				}
				let mut nonce = [0u8; AES_NONCE_LEN]; // Unnecessary write
				nonce.copy_from_slice(unsafe { buf.get_unchecked(..AES_NONCE_LEN) });
				Ok(AesGcmIncrementingNonceVersion::V0 {
					nonce: nonce,
					chunk_len: ChunkLenType::from_slice(
						unsafe { buf.get_unchecked(AES_NONCE_LEN .. AES_NONCE_LEN + size_of::<ChunkLenType>()) }
					).map_err(|_| {DeserializationErrorInternal::SliceError})?
				})
			},
			_ => {
				Err(DeserializationErrorInternal::InvalidData)
			}
		}
	}

	fn buf_len(&self) -> usize {
		1 + // Version
		match self {
			AesGcmIncrementingNonceVersion::V0 { nonce: _, chunk_len: _ } => AES_NONCE_LEN + size_of::<ChunkLenType>()
		}
	}

	fn into_buf(&self, buf: &mut [u8]) -> Result<(), SerializationErrorInternal> {
		if buf.len() < self.buf_len() {
			return Err(SerializationErrorInternal::BufferTooShort);
		};
		match self {
			AesGcmIncrementingNonceVersion::V0 { nonce, chunk_len } => {
				unsafe {
					*(buf.get_unchecked_mut(0)) = 0;
					let buf = buf.get_unchecked_mut(1..);
					buf.get_unchecked_mut(..AES_NONCE_LEN).copy_from_slice(nonce);
					chunk_len.write_to_slice(
						buf.get_unchecked_mut(AES_NONCE_LEN .. AES_NONCE_LEN + size_of::<ChunkLenType>())
					).map_err(|_| SerializationErrorInternal::SliceError)?;
				}

				Ok(())
			}
		}
	}
}

impl ByteSerializable for Algorithm {
	fn from_source(src: &mut dyn Source<u8>) -> Result<Self, DeserializationErrorInternal> where Self: Sized {
		let mut type_buf = [0u8; 1];
		if let Err(_) = src.fill_buf(&mut type_buf) {
			return Err(DeserializationErrorInternal::InsufficientData);
		};
		match unsafe { type_buf.get_unchecked(0) } {
			0 => {
				Ok(Algorithm::AesGcmIncrementingNonce(AesGcmIncrementingNonceVersion::from_source(src)?))
			},
			_ => Err(DeserializationErrorInternal::InvalidData)
		}
	}

	fn buf_len(&self) -> usize {
		1 + match self {
			Algorithm::AesGcmIncrementingNonce(inner) => inner.buf_len()
		}
	}

	fn into_buf(&self, buf: &mut [u8]) -> Result<(), SerializationErrorInternal> {
		if buf.len() < self.buf_len() {
			return Err(SerializationErrorInternal::BufferTooShort);
		};
		match self {
			Algorithm::AesGcmIncrementingNonce(inner) => {
				unsafe { *(buf.get_unchecked_mut(0)) = 0; }
				let buf = unsafe { buf.get_unchecked_mut(1..) };
				inner.into_buf(buf)?;
				Ok(())
			}
		}
	}
}
