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

use argon2::{Algorithm::Argon2id, Argon2, Params};

use crate::{CoreError, utils::*};

/// Hash / key derivation functions.
/// These are used to derive the final key from the password before encrypting/decrypting,
/// and can optionally be used to provide a confirmation hash for the password.
/// Associated with the variants is all the metadata that needs to be saved alongside the ciphertext
/// for decryption to be possible.
/// This includes things like salts, but never the actual key/input out of which the has has been computed.
/// 
/// Currently, only Argon2id is supported as a hash function.
#[derive(PartialEq)]
pub enum HashFunction {
	/// No hash function is used in the corresponding place.
	/// For key confirmation, this means there is no key confirmation information.
	/// For key derivation, this is invalid.
	None,

	/// Buffer layout:\
	/// m_cost: 4 bytes\
	/// t_cost: 4 bytes\
	/// p_cost: 4 bytes\
	/// Salt length: 1 byte\
	/// Salt: Variable number of bytes
    Argon2id {
        m_cost: u32,
		t_cost: u32,
		p_cost: u32,
        salt: Box<[u8]> // This also saves the length of the salt
    }
}

type HashFuncOutputLenType = i32;
impl HashFunction {

	// We don't need to calculate the length of the key / salt because that
	// can be handled in the corresponding ByteSerializable impl
	pub const fn output_length_range(&self) -> Range<HashFuncOutputLenType> {
		match self {
			HashFunction::None => Range { min: 0, max: 0 },
			HashFunction::Argon2id { m_cost: _, t_cost: _, p_cost: _, salt: _ } => {
				Range { min: 10, max: 64 }
			},
		}
	}

	pub fn hash(&self, input: &[u8], out_buf: &mut [u8]) -> Result<(), ()> {
		match self {
			HashFunction::None => {
				Err(())
			}
			HashFunction::Argon2id { m_cost, t_cost, p_cost, salt } => {
				Argon2::new(Argon2id, argon2::Version::V0x13,
					Params::new(*m_cost, *t_cost, *p_cost, None).unwrap()
				).hash_password_into(input, salt.as_ref(), out_buf).unwrap();
				Ok(())
			},
		}
	}

	/// Hashes input intenrally. Returns false if that hash is confirmed to be different than the supposed_hash,
	/// true otherwise (as is the case with None, which will alway return true).
	pub fn compare(&self, input: &[u8], supposed_hash: &[u8]) -> bool {
		match self {
			HashFunction::None => true,
			_ => {
				let mut out_buf = vec![0u8; supposed_hash.len()];
				self.hash(input, out_buf.as_mut()).unwrap();
				out_buf == supposed_hash
			}
		}
	}
}

impl ByteSerializable for HashFunction {
	fn from_source(src: &mut dyn Source<u8>) -> Result<Self, CoreError> where Self: Sized {
		let mut version = [0u8; 1];
		if let Err(_) = src.fill_buf(&mut version) {
			eprintln!("Insufficient data to determine type of hash function.");
			return Err(CoreError::Deserialize_InsufficientData_HashFunction_Type);
		};
		match unsafe { version.get_unchecked(0) } {
			0 => Ok(HashFunction::None),
			1 => {
				let mut params_buf = [0u8; 13];
				if let Err(_) = src.fill_buf(&mut params_buf) {
					eprintln!("Insufficient data to determine parameters for Argon2id.");
					return Err(CoreError::Deserialize_InsufficientData_HashFunction_Argon2id_Params);
				}

				let salt_len = u8::from_slice(unsafe { params_buf.get_unchecked(12..13) }).unwrap();

				let mut salt_buf = vec![0; salt_len as usize].into_boxed_slice();
				if let Err(_) = src.fill_buf(salt_buf.as_mut()) {
					eprintln!("Salt length has been read, but data is insufficient.");
					return Err(CoreError::Deserialize_InsufficientData_HashFunction_Argon2id_Salt);
				}

				Ok(HashFunction::Argon2id {
					m_cost: u32::from_slice(unsafe {params_buf.get_unchecked(0..4) }).unwrap(),
					t_cost: u32::from_slice(unsafe {params_buf.get_unchecked(4..8) }).unwrap(),
					p_cost: u32::from_slice(unsafe {params_buf.get_unchecked(8..12) }).unwrap(),
					salt: salt_buf
				})
			},
			_ => {
				eprintln!("Invalid type of hash function.");
				Err(CoreError::Deserialize_InvalidData_HashFunction_InvalidType)
			}
		}
	}

	fn buf_len(&self) -> usize {
		1 + match self {
			HashFunction::None => 0,
			HashFunction::Argon2id { m_cost: _, t_cost: _, p_cost: _, salt }
				=> 4 + 4 + 4 + 1 + salt.len()
		}
	}

	fn into_buf(&self, buf: &mut [u8]) -> Result<(), CoreError> {
		if buf.len() < self.buf_len() {
			eprintln!("Buffer length insufficient to write hash function.");
			return Err(CoreError::Serialize_BufferTooShort_HashFunction);
		}

		match self {
			HashFunction::None => {
				unsafe { *(buf.get_unchecked_mut(0)) = 0; }
			},
			HashFunction::Argon2id { m_cost, t_cost, p_cost, salt } => {
				unsafe { // We know these are safe since we have checked the length of buf above
					*(buf.get_unchecked_mut(0)) = 1;
					m_cost.write_to_slice(buf.get_unchecked_mut(1..5)).map_err(|_| CoreError::Serialize_SliceError_HashFunction)?;
					t_cost.write_to_slice(buf.get_unchecked_mut(5..9)).map_err(|_| CoreError::Serialize_SliceError_HashFunction)?;
					p_cost.write_to_slice(buf.get_unchecked_mut(9..13)).map_err(|_| CoreError::Serialize_SliceError_HashFunction)?;
					(salt.len() as u8).write_to_slice(buf.get_unchecked_mut(13..14))
						.map_err(|_| CoreError::Serialize_SliceError_HashFunction)?; // Salt length can't exceed 255
					buf.get_unchecked_mut(14..self.buf_len()).copy_from_slice(salt);
				}
			}
		};
		Ok(())
	}
}

const AES_NONCE_LEN: usize = 12;
type ChunkLenType = u32;
#[derive(PartialEq)]
#[derive(Clone)]
pub enum Algorithm {
    AesGcmIncrementingNonce {
		nonce: [u8; AES_NONCE_LEN],
		chunk_len: ChunkLenType
	}
}
impl ByteSerializable for Algorithm {
	fn from_source(src: &mut dyn Source<u8>) -> Result<Self, CoreError> where Self: Sized {
		let mut version = [0u8; 1];
		if let Err(_) = src.fill_buf(&mut version) {
			eprintln!("Insufficient data to determine type of algorithm.");
			return Err(CoreError::Deserialize_InsufficientData_Algorithm_Type);
		};
		match unsafe { version.get_unchecked(0) } {
			0 => {
				let mut buf = [0u8; AES_NONCE_LEN + size_of::<ChunkLenType>()];
				if let Err(_) = src.fill_buf(&mut buf) {
					eprintln!("Insufficient data to specify AesGcmIncrementingNonce algorithm.");
					return Err(CoreError::Deserialize_InsufficientData_Algorithm_AesGcmIncrementingNonce_Data);
				}
				let mut nonce = [0u8; AES_NONCE_LEN]; // Unnecessary write
				nonce.copy_from_slice(buf.get(..AES_NONCE_LEN).unwrap());
				Ok(Algorithm::AesGcmIncrementingNonce {
					nonce: nonce,
					chunk_len: ChunkLenType::from_slice(
						buf.get(AES_NONCE_LEN .. AES_NONCE_LEN + size_of::<ChunkLenType>()).unwrap()
					).unwrap()
				})
			},
			_ => {
				eprintln!("Invalid type of algorithm.");
				Err(CoreError::Deserialize_InvalidData_Algorithm_InvalidType)
			}
		}
	}

	fn buf_len(&self) -> usize {
		1 + match self {
			Algorithm::AesGcmIncrementingNonce { nonce: _, chunk_len: _ } => AES_NONCE_LEN + size_of::<ChunkLenType>(),
		}
	}

	fn into_buf(&self, buf: &mut [u8]) -> Result<(), CoreError> {
		if buf.len() < self.buf_len() {
			eprintln!("Buffer length insufficient to write algorithm.");
			return Err(CoreError::Serialize_BufferTooShort_Algorithm);
		}
		match self {
			Algorithm::AesGcmIncrementingNonce { nonce, chunk_len } => {
				unsafe { *(buf.get_unchecked_mut(0)) = 0 }
				let buf = &mut buf[1..];
				unsafe { buf.get_unchecked_mut(..AES_NONCE_LEN) }.copy_from_slice(nonce);
				chunk_len.write_to_slice(
					unsafe { buf.get_unchecked_mut(AES_NONCE_LEN .. AES_NONCE_LEN + size_of::<ChunkLenType>()) }
				).map_err(|_| CoreError::Serialize_SliceError_Algorithm)?;
				Ok(())
			}
		}
	}
}

#[derive(PartialEq)]
pub enum Metadata {
	V0 {
		confirmation: HashFunction,
		kdf: HashFunction,
		algorithm: Algorithm
	}
}

impl Metadata {
	pub fn to_buf(&self) -> Result<Box<[u8]>, CoreError> {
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
						.map_err(|_| CoreError::Serialize_SliceError_Metadata)?;
					confirmation.into_buf(buf.get_unchecked_mut(CONF_BEGIN .. conf_end))?;
					kdf.into_buf(buf.get_unchecked_mut(kdf_begin .. kdf_end))?;
					algorithm.into_buf(buf.get_unchecked_mut(algo_begin .. algo_end))?;
				}
				Ok(buf)
			}
		}
	}

	/// This function is guaranteed to only read as many bytes from the Source as it actually uses.
	pub fn from_source(src: &mut dyn Source<u8>) -> Result<Self, CoreError> where Self: Sized {
		let mut version = [0u8; 1];
		src.fill_buf(&mut version).map_err(|_| CoreError::Deserialize_InsufficientData_Metadata_Version)?;
		match unsafe { *(version.get_unchecked(0)) } {
			0 => {
				let confirmation = HashFunction::from_source(src)?;
				let kdf = HashFunction::from_source(src)?;
				let algo = Algorithm::from_source(src)?;
				Ok(Metadata::V0 { confirmation: confirmation, kdf: kdf, algorithm: algo })
			},
			n => {
				eprintln!("Cannot construct Metadata: Invalid version.");
				Err(CoreError::Deserialize_InvalidData_Metadata_IncompatibleVersion(0, n))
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
		for i in 1..256 {
			let instance = gen_random_hash_function();
			let mut buf = gen_boxed_slice::<u8>(instance.buf_len());
			instance.into_buf(buf.as_mut())?;
			let mut draining_slice = DrainingSlice::from_slice(buf.as_ref());
			let other_instance = HashFunction::from_source(&mut draining_slice)?;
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
			let mut salt = gen_boxed_slice(255); // Will break if salt length > 255 because of u8 wrapping. That's fine
			OsRng.try_fill_bytes(salt.as_mut()).unwrap();
			HashFunction::Argon2id {
				m_cost: OsRng.try_next_u32().unwrap(),
				t_cost: OsRng.try_next_u32().unwrap(),
				p_cost: OsRng.try_next_u32().unwrap(),
				salt: salt
			}
		}
	}

	#[test]
	fn algo_serialization() -> Result<(), ()> {
		for i in 1..256 {
			let instance = gen_random_algo();
			let mut buf = gen_boxed_slice::<u8>(instance.buf_len());
			instance.into_buf(buf.as_mut())?;
			let mut draining_slice = DrainingSlice::from_slice(buf.as_ref());
			let other_instance = Algorithm::from_source(&mut draining_slice)?;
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
		Algorithm::AesGcmIncrementingNonce {
			nonce: nonce,
			chunk_len: OsRng.try_next_u32().unwrap()
		}
	}

	#[test]
	fn metadata_serialization() -> Result<(), ()> {
		for i in 1..256 {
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
