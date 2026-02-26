// Serialization and deserialization of parameters.

// Buffer structure
// ----------------------------------------------
// 1 - Version
// ? - Version-specific data, see below

// Version 0 format
// ----------------------------------------------
// 1 - Confirmation function (0 = None)
// ? - confirmation function data
// 1 - Key derivation function
// ? - KDF data
// 1 - Algorithm
// 1 - Algorithm version
// ? - Algorithm data (nonces, auth tags...)
// ? - Ciphertext

mod hash_functions;
pub use hash_functions::*;
mod algorithms;
pub use algorithms::*;

use crate::{DeserializationError, DeserializationErrorInternal, SerializationError, SerializationErrorInternal, utils::*};

#[derive(PartialEq)]
pub enum Metadata {
	V0 {
		confirmation: HashFunction,
		kdf: HashFunction,
		algorithm: Algorithm
	}
}

impl Metadata {
	pub fn to_buf(&self) -> Result<Box<[u8]>, SerializationError> {
		match self {
			Metadata::V0 { confirmation, kdf, algorithm } => {
				const V_BEGIN: usize = 0;
				const V_END: usize = 1;
				const CONF_BEGIN: usize = V_END;
				let conf_end = CONF_BEGIN + confirmation.buf_len();
				let kdf_begin = conf_end;
				let kdf_end = kdf_begin + kdf.buf_len();
				let algo_begin = kdf_end;
				let algo_end = algo_begin + algorithm.buf_len();
				let len = algo_end;
				let mut buf = vec![0u8; len].into_boxed_slice();
				unsafe { // These are safe since we've just initialized buf with enough length
					0u8.write_to_slice(buf.get_unchecked_mut(V_BEGIN .. V_END))
						.map_err(|_| SerializationError::SliceError_Metadata)?;
					confirmation.into_buf(buf.get_unchecked_mut(CONF_BEGIN .. conf_end)).map_err(|e| {
						match e {
							SerializationErrorInternal::SliceError => SerializationError::SliceError_Checksum,
							SerializationErrorInternal::BufferTooShort => SerializationError::BufferTooShort_Checksum,
						}
					})?;
					kdf.into_buf(buf.get_unchecked_mut(kdf_begin .. kdf_end)).map_err(|e| {
						match e {
							SerializationErrorInternal::SliceError => SerializationError::SliceError_KDF,
							SerializationErrorInternal::BufferTooShort => SerializationError::BufferTooShort_KDF,
						}
					})?;
					algorithm.into_buf(buf.get_unchecked_mut(algo_begin .. algo_end)).map_err(|e| {
						match e {
							SerializationErrorInternal::SliceError => SerializationError::SliceError_Algorithm,
							SerializationErrorInternal::BufferTooShort => SerializationError::BufferTooShort_Algorithm,
						}
					})?;
				}
				Ok(buf)
			}
		}
	}

	/// This function is guaranteed to only read as many bytes from the Source as it actually uses.
	pub fn from_source(src: &mut dyn Source<u8>) -> Result<Self, DeserializationError> where Self: Sized {
		let mut version = [0u8; 1];
		src.fill_buf(&mut version).map_err(|_| DeserializationError::InsufficientData_Metadata_Version)?;
		match unsafe { *(version.get_unchecked(0)) } {
			0 => {
				let confirmation = HashFunction::from_source(src).map_err(|e| {
					match e {
						DeserializationErrorInternal::SliceError => DeserializationError::SliceError_Checksum,
						DeserializationErrorInternal::InsufficientData => DeserializationError::InsufficientData_Checksum,
						DeserializationErrorInternal::InvalidData => DeserializationError::InvalidData_Checksum,
					}
				})?;
				let kdf = HashFunction::from_source(src).map_err(|e| {
					match e {
						DeserializationErrorInternal::SliceError => DeserializationError::SliceError_KDF,
						DeserializationErrorInternal::InsufficientData => DeserializationError::InsufficientData_KDF,
						DeserializationErrorInternal::InvalidData => DeserializationError::InvalidData_KDF,
					}
				})?;
				let algo = Algorithm::from_source(src).map_err(|e| {
					match e {
						DeserializationErrorInternal::SliceError => DeserializationError::SliceError_Algorithm,
						DeserializationErrorInternal::InsufficientData => DeserializationError::InsufficientData_Algorithm,
						DeserializationErrorInternal::InvalidData => DeserializationError::InvalidData_Algorithm,
					}
				})?;
				Ok(Metadata::V0 { confirmation: confirmation, kdf: kdf, algorithm: algo })
			},
			n => {
				Err(DeserializationError::InvalidData_Metadata_IncompatibleVersion(0, n))
			}
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	use rand_core::{OsRng, TryRngCore};

	#[test]
	fn hash_function_serialization() -> Result<(), ()> {
		for _ in 1..256 {
			let instance = gen_random_hash_function();
			let mut buf = vec![0u8; instance.buf_len()].into_boxed_slice();
			instance.into_buf(buf.as_mut()).map_err(|_| ())?;
			let mut draining_slice = DrainingSlice::from_slice(buf.as_ref());
			let other_instance = HashFunction::from_source(&mut draining_slice).map_err(|_| ())?;
			if instance != other_instance {
				eprintln!("Instances are not equal!");
				return Err(())
			}
		}
		Ok(())
	}

	fn gen_random_hash_function() -> HashFunction {
		let mut rand_buf = [0u8; 1];
		OsRng.try_fill_bytes(&mut rand_buf).unwrap();
		if rand_buf[0] < 128 {
			eprintln!("Returning HashFunction::None.");
			HashFunction::None
		} else {
			eprintln!("Returning HashFunction::Argon2id.");
			let mut salt = vec![0u8; 255].into_boxed_slice(); // Will break if salt length > 255 because of u8 wrapping. That's fine
			OsRng.try_fill_bytes(salt.as_mut()).unwrap();
			HashFunction::Argon2id(Argon2idVersion::V0 {
				m_cost: OsRng.try_next_u32().unwrap(),
				t_cost: OsRng.try_next_u32().unwrap(),
				p_cost: OsRng.try_next_u32().unwrap(),
				salt: salt
			})
		}
	}

	#[test]
	fn algo_serialization() -> Result<(), ()> {
		for _ in 1..256 {
			let instance = gen_random_algo();
			let mut buf = vec![0u8; instance.buf_len()].into_boxed_slice();
			instance.into_buf(buf.as_mut()).map_err(|_| ())?;
			let mut draining_slice = DrainingSlice::from_slice(buf.as_ref());
			let other_instance = Algorithm::from_source(&mut draining_slice).map_err(|_| ())?;
			if instance != other_instance {
				eprintln!("Instances are not equal!");
				return Err(())
			}
		}
		Ok(())
	}

	fn gen_random_algo() -> Algorithm {
		let mut nonce = [0u8; 12];
		OsRng.try_fill_bytes(nonce.as_mut_slice()).unwrap();
		Algorithm::AesGcmIncrementingNonce(AesGcmIncrementingNonceVersion::V0 {
			nonce,
			chunk_len: OsRng.try_next_u32().unwrap()
		})
	}

	#[test]
	fn metadata_serialization() -> Result<(), ()> {
		for _ in 1..256 {
			let instance = Metadata::V0 {
				confirmation: gen_random_hash_function(),
				kdf: gen_random_hash_function(),
				algorithm: gen_random_algo()
			};
			let buf = instance.to_buf().unwrap();
			let mut draining_slice = DrainingSlice::from_slice(&buf);
			let other_instance = Metadata::from_source(&mut draining_slice).unwrap();
			if instance != other_instance {
				eprintln!("Instances are not equal!");
				return Err(())
			}
		}
		Ok(())
	}
}
