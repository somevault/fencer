// TODO: Clean up re-exports

mod errors;
pub use errors::*;
mod utils;
pub use utils::*;
mod metadata;
pub use metadata::*;

use aes_gcm::Aes256Gcm;
use aes_gcm::KeyInit;
use aes_gcm::aead::AeadInPlace;
use aes_gcm::aead::generic_array::GenericArray;
use std::iter::Iterator;

const AES_KEYLENGTH: usize = 32;

/// The generic SPACING parameter must equal the length of the auth tag that will be generated.
pub fn encrypting_loop<const SPACING: usize>(
	source: impl Iterator<Item = Box<[u8]>>,
	callback: &dyn Fn(Box<[u8]>),
	algorithm: Algorithm,
	key: &[u8]
) -> Result<(), ()> {
    eprintln!("Started encrypting loop.");
	match algorithm {
		Algorithm::AesGcmIncrementingNonce { mut nonce, chunk_len: _ } => {
			if key.len() != AES_KEYLENGTH {
				eprintln!("Key doesn't have the correct length for AES-GCM: Should be 32 bytes.\n
					This is probably an implementation error.");
				return Err(());
			}
			let instance = Aes256Gcm::new(GenericArray::from_slice(key));
            eprintln!("Initialized encryption. Waiting for input...");
			for mut buf in source {
				let (data_buf, auth_tag_buf) = buf.split_at_mut(buf.len() - SPACING);
				let auth_tag = instance.encrypt_in_place_detached(
					GenericArray::from_slice(&nonce), &[0; 0], data_buf
				).map_err(|e| { eprintln!("Error encrypting data: {}", e.to_string()); () } )?;

				auth_tag_buf.copy_from_slice(&auth_tag);

				callback(buf);

				increment_le_slice(&mut nonce);
			}
            eprintln!("Encrypting thread isn't receiving any more buffers.");
		}
	}
	Ok(())
}

pub fn decrypting_loop<const SPACING: usize>(
	source: impl Iterator<Item = Box<[u8]>>,
	callback: &dyn Fn(Box<[u8]>),
	algorithm: Algorithm,
	key: &[u8]
) -> Result<(), ()> {
    eprintln!("Started decrypting loop");
	match algorithm {
		Algorithm::AesGcmIncrementingNonce { mut nonce, chunk_len: _ } => {
			if key.len() != AES_KEYLENGTH {
				eprintln!("Key doesn't have the correct length for AES-GCM: Should be 32 bytes.");
				eprintln!("\tThis is probably an implementation error.");
				return Err(());
			}
			let instance = Aes256Gcm::new(GenericArray::from_slice(key));
			for mut buf in source {
				let splindex = buf.len() - SPACING;
				eprintln!("Decrypting thread received buffer of length {}. Since spacing is {}, it will be split at {}",
					buf.len(), SPACING, splindex);
				let (data_buf, auth_tag_buf) = buf.split_at_mut(splindex);
				instance.decrypt_in_place_detached(
					GenericArray::from_slice(&nonce), &[0; 0], data_buf, GenericArray::from_slice(auth_tag_buf)
				).map_err(|e| { eprintln!("Error decrypting data: {}", e.to_string()); () } )?;
				
				callback(buf);

				increment_le_slice(&mut nonce);
			}
		}
	}
	Ok(())
}
