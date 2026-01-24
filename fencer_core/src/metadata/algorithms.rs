use crate::{ByteSerializable, CoreError, Source, utils::ToAndFromBytes};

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
	fn from_source(src: &mut dyn Source<u8>) -> Result<Self, CoreError> where Self: Sized {
		let mut version_buf = [0u8; 1];
		if let Err(_) = src.fill_buf(&mut version_buf) { // To do
			todo!("Insufficient data to determine version of AesGcmIncrementingNonce algorithm");
		};
		match unsafe { version_buf.get_unchecked(0) } {
			0 => {
				let mut buf = [0u8; AES_NONCE_LEN + size_of::<ChunkLenType>()];
				if let Err(_) = src.fill_buf(&mut buf) {
					todo!("Insufficient data to specify data for AesGcmIncrementingNonce algorithm, version 0");
				}
				let mut nonce = [0u8; AES_NONCE_LEN]; // Unnecessary write
				nonce.copy_from_slice(buf.get(..AES_NONCE_LEN).unwrap());
				Ok(AesGcmIncrementingNonceVersion::V0 {
					nonce: nonce,
					chunk_len: ChunkLenType::from_slice(
						buf.get(AES_NONCE_LEN .. AES_NONCE_LEN + size_of::<ChunkLenType>()).unwrap()
					).unwrap()
				})
			},
			_ => {
				todo!("Invalid version of AesGcmIncrementingNonce algorithm");
			}
		}
	}

	fn buf_len(&self) -> usize {
		1 + // Version
		match self {
			AesGcmIncrementingNonceVersion::V0 { nonce: _, chunk_len: _ } => AES_NONCE_LEN + size_of::<ChunkLenType>()
		}
	}

	fn into_buf(&self, buf: &mut [u8]) -> Result<(), CoreError> {
		if buf.len() < self.buf_len() {
			eprintln!("Buffer length insufficient to write data for AesGcmIncrementingNonce algorithm version 0.");
			return Err(CoreError::Serialize_BufferTooShort_Algorithm);
		};
		match self {
			AesGcmIncrementingNonceVersion::V0 { nonce, chunk_len } => {
				unsafe {
					*(buf.get_unchecked_mut(0)) = 0;
					let buf = buf.get_unchecked_mut(1..);
					buf.get_unchecked_mut(..AES_NONCE_LEN).copy_from_slice(nonce);
					chunk_len.write_to_slice(
						buf.get_unchecked_mut(AES_NONCE_LEN .. AES_NONCE_LEN + size_of::<ChunkLenType>())
					).map_err(|_| CoreError::Serialize_SliceError_Algorithm)?;
				}

				Ok(())
			}
		}
	}
}

impl ByteSerializable for Algorithm {
	fn from_source(src: &mut dyn Source<u8>) -> Result<Self, CoreError> where Self: Sized {
		let mut type_buf = [0u8; 1];
		if let Err(_) = src.fill_buf(&mut type_buf) {
			todo!("Insufficient data to specify type of algorithm");
		};
		match unsafe { type_buf.get_unchecked(0) } {
			0 => {
				Ok(Algorithm::AesGcmIncrementingNonce(AesGcmIncrementingNonceVersion::from_source(src)?))
			},
			_ => {
				todo!("Invalid type of algorithm");
			}
		}
	}

	fn buf_len(&self) -> usize {
		1 + match self {
			Algorithm::AesGcmIncrementingNonce(inner) => inner.buf_len()
		}
	}

	fn into_buf(&self, buf: &mut [u8]) -> Result<(), CoreError> {
		if buf.len() < self.buf_len() {
			eprintln!("Buffer length insufficient to write data for algorithm.");
			return Err(CoreError::Serialize_BufferTooShort_Algorithm);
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
