use crate::{ByteSerializable, DeserializationErrorInternal, HashingError, Range, SerializationErrorInternal, Source, utils::ToAndFromBytes};

use argon2::{Algorithm::Argon2id, Argon2, Params};

/// Hash / key derivation functions.
/// These are used to derive the final key from the password before encrypting/decrypting,
/// and can optionally be used to provide a confirmation hash for the password.
/// Associated with the variants is all the metadata that needs to be saved alongside the ciphertext
/// for decryption to be possible.
/// This includes things like salts, but never the actual key/input out of which the has has been computed.
/// 
/// Currently, only Argon2id is supported as a hash function.
/// 
/// Buffer layout:\
/// Type: 1 byte\
/// Version: 1 byte\
/// Type- and version-specific data: Variable length
#[derive(PartialEq)]
pub enum HashFunction {
	/// No hash function is used in the corresponding place.
	/// For key confirmation, this means there is no key confirmation information.
	/// For key derivation, this is invalid.
	None,

	/// Argon2id.
    Argon2id(Argon2idVersion)
}

#[derive(PartialEq)]
pub enum Argon2idVersion {

	/// Buffer layout:\
	/// m_cost: 4 bytes\
	/// t_cost: 4 bytes\
	/// p_cost: 4 bytes\
	/// Salt length: 1 byte\
	/// Salt: Variable number of bytes
	V0 {
		m_cost: u32,
		t_cost: u32,
		p_cost: u32,
        salt: Box<[u8]> // This also saves the length of the salt
	}
}

impl ByteSerializable for Argon2idVersion {
	fn from_source(src: &mut dyn Source<u8>) -> Result<Self, DeserializationErrorInternal> where Self: Sized {
		let mut buf = [0u8; 14];
		if let Err(_) = src.fill_buf(&mut buf) {
			return Err(DeserializationErrorInternal::InsufficientData);
		}

		let version = unsafe { buf.get_unchecked(0) };
		match version {
			0 => {
				let salt_len = u8::from_slice(unsafe { buf.get_unchecked(13..14) })
					.map_err(|_| {DeserializationErrorInternal::SliceError})?;

				let mut salt_buf = vec![0; salt_len as usize].into_boxed_slice();
				if let Err(_) = src.fill_buf(salt_buf.as_mut()) {
					return Err(DeserializationErrorInternal::InsufficientData);
				}

				Ok(Argon2idVersion::V0 {
					m_cost: u32::from_slice(unsafe {buf.get_unchecked(1..5) })
						.map_err(|_| {DeserializationErrorInternal::SliceError})?,
					t_cost: u32::from_slice(unsafe {buf.get_unchecked(5..9) })
						.map_err(|_| {DeserializationErrorInternal::SliceError})?,
					p_cost: u32::from_slice(unsafe {buf.get_unchecked(9..13) })
						.map_err(|_| {DeserializationErrorInternal::SliceError})?,
					salt: salt_buf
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
			Argon2idVersion::V0 { m_cost: _, t_cost: _, p_cost: _, salt }
				=> 4 + 4 + 4 + 1 + salt.len()
		}
	}

	fn into_buf(&self, buf: &mut [u8]) -> Result<(), SerializationErrorInternal> {
		if buf.len() < self.buf_len() {
			return Err(SerializationErrorInternal::BufferTooShort);
		};

		match self {
			Argon2idVersion::V0 { m_cost, t_cost, p_cost, salt } => {
				unsafe { // We know these are safe since we have checked the length of buf above
					*(buf.get_unchecked_mut(0)) = 0;
					m_cost.write_to_slice(buf.get_unchecked_mut(1..5)).map_err(|_| SerializationErrorInternal::SliceError)?;
					t_cost.write_to_slice(buf.get_unchecked_mut(5..9)).map_err(|_| SerializationErrorInternal::SliceError)?;
					p_cost.write_to_slice(buf.get_unchecked_mut(9..13)).map_err(|_| SerializationErrorInternal::SliceError)?;
					(salt.len() as u8).write_to_slice(buf.get_unchecked_mut(13..14))
						.map_err(|_| SerializationErrorInternal::SliceError)?; // Salt length can't exceed 255
					buf.get_unchecked_mut(14..self.buf_len()).copy_from_slice(salt);
				};
			}
		}

		Ok(())
	}
}

type HashFuncOutputLenType = i32;
impl HashFunction {

	// We don't need to calculate the length of the key / salt because that
	// can be handled in the corresponding ByteSerializable impl
	pub(crate) const fn output_length_range(&self) -> Range<HashFuncOutputLenType> {
		match self {
			HashFunction::None => Range { min: 0, max: 0 },
			HashFunction::Argon2id(version) => {
				match version {
					Argon2idVersion::V0 { m_cost: _, t_cost: _, p_cost: _, salt: _ } => {
						Range { min: 10, max: 64 }
					}
				}
			},
		}
	}

	pub fn hash(&self, input: &[u8], out_buf: &mut [u8]) -> Result<(), HashingError> {
		match self {
			HashFunction::None => {
				Err(HashingError::CalledOnNone)
			}
			HashFunction::Argon2id(version_data) => {
				match version_data {
					Argon2idVersion::V0 { m_cost, t_cost, p_cost, salt } => {
						Argon2::new(Argon2id, argon2::Version::V0x13,
							Params::new(*m_cost, *t_cost, *p_cost, None)
								.map_err(|_| HashingError::Argon2id_Params)?
						).hash_password_into(input, salt.as_ref(), out_buf)
							.map_err(|_| HashingError::Argon2id_Hashing)?;
						Ok(())
					}
				}
			},
		}
	}

	/// Hashes input internally. Returns false if that hash is confirmed to be different than the supposed_hash,
	/// true otherwise (as is the case with None, which will always return true).
	pub fn compare(&self, input: &[u8], supposed_hash: &[u8]) -> Result<bool, HashingError> {
		match self {
			HashFunction::None => Ok(true),
			_ => {
				let mut out_buf = vec![0u8; supposed_hash.len()];
				self.hash(input, out_buf.as_mut())?;
				Ok(out_buf == supposed_hash)
			}
		}
	}
}

impl ByteSerializable for HashFunction {
	fn from_source(src: &mut dyn Source<u8>) -> Result<Self, DeserializationErrorInternal> where Self: Sized {
		let mut func_type_buf = [0u8; 1];
		if let Err(_) = src.fill_buf(&mut func_type_buf) {
			return Err(DeserializationErrorInternal::InsufficientData);
		};
		match unsafe { func_type_buf.get_unchecked(0) } {
			0 => Ok(HashFunction::None),
			1 => Ok(HashFunction::Argon2id(Argon2idVersion::from_source(src)?)),
			_ => {
				Err(DeserializationErrorInternal::InvalidData)
			}
		}
	}

	fn buf_len(&self) -> usize {
		1 + match self {
			HashFunction::None => 0,
			HashFunction::Argon2id(inner) => inner.buf_len()
		}
	}

	fn into_buf(&self, buf: &mut [u8]) -> Result<(), SerializationErrorInternal> {
		if buf.len() < self.buf_len() {
			return Err(SerializationErrorInternal::BufferTooShort);
		}

		match self {
			HashFunction::None => {
				unsafe { *(buf.get_unchecked_mut(0)) = 0; }
			},
			HashFunction::Argon2id(inner) => {
				unsafe {
					*(buf.get_unchecked_mut(0)) = 1;
					inner.into_buf(&mut buf.get_unchecked_mut(1..))?;
				}
			}
		};
		Ok(())
	}
}
