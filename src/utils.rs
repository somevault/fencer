use std::{fs::File, io::Write, sync::mpsc::{self, Receiver, SyncSender}, thread::Builder};

use fencer_core::{AesGcmIncrementingNonceError, Algorithm, processing_loop, truncate_box};

use crate::FencerErrorCode;

/// Starts up the three threads and waits for them to finish.
/// Assumes metadata has already been handled.
pub fn run_ouroboros<const ENCRYPT: bool, const KEY_SIZE: usize>(
	buf_count: usize,
	in_stream: File, out_stream: File,
	algorithm: Algorithm,
	key: Box<[u8]>
) -> Result<(), FencerErrorCode> {
	match algorithm {
		Algorithm::AesGcmIncrementingNonce(algo_version_data) => {
			match algo_version_data {
				fencer_core::AesGcmIncrementingNonceVersion::V0 { nonce: _, chunk_len } => {
					let (to_proc_thread, from_reading_thread) = mpsc::sync_channel::<Box<[u8]>>(buf_count);
					let (to_writing_thread, from_proc_thread) = mpsc::sync_channel::<Box<[u8]>>(buf_count);
					let (to_reading_thread, from_writing_thread) = mpsc::sync_channel::<Box<[u8]>>(buf_count);

					let (read_spacing, write_spacing, proc_name) = if ENCRYPT {
						(16, 0, "Encryption thread")
					} else {
						(0, 16, "Decryption thread")
					};

					let read_handle = Builder::new().name("Reading thread".to_owned()).spawn(move || {
						reading_loop(from_writing_thread, to_proc_thread, read_spacing, in_stream)
					}).map_err(|e| {
						eprintln!("Reading thread could not be spawned: {}", e.to_string());
						FencerErrorCode::ThreadSpawn_Read
					})?;

					// Send initial buffers into the system
					for _ in 1..buf_count {
						let buf = vec![0u8; chunk_len as usize].into_boxed_slice();
						to_reading_thread.send(buf).unwrap_or_else(|e| {
							eprintln!("Sending initial buffer to reading thread failed: {}", e);
							eprintln!("This could be due to the reading thread already having reached EOF.");
							eprintln!("The program will continue as normal.");
						});
					}

					let proc_handle = Builder::new().name(proc_name.to_owned()).spawn(move || {
						processing_loop::<ENCRYPT, 16>(from_reading_thread.iter(), &|buf| {
							to_writing_thread.send(buf).expect("Writing thread should not close before processing thread");
						},
						algorithm, key.as_ref())
					}).map_err(|e| {
						eprintln!("Processing thread could not be spawned: {}", e.to_string());
						FencerErrorCode::ThreadSpawn_Process
					})?;

					let write_handle = Builder::new().name("Writing thread".to_owned()).spawn(move || {
						writing_loop(from_proc_thread, to_reading_thread, write_spacing, out_stream)
					}).map_err(|e| {
						eprintln!("Writing thread could not be spawned: {}", e.to_string());
						FencerErrorCode::ThreadSpawn_Write
					})?;

					read_handle.join().expect("Reading thread should not panic.").map_err(|e| {
						match e {
							ReadingLoopError::BufSend => todo!(),
							ReadingLoopError::BufRecv => todo!(),
							ReadingLoopError::FileReadError => todo!(),
							ReadingLoopError::Overread => todo!(),
						}
					});
					proc_handle.join().expect("Encryption thread should not panic.").map_err(|e| {
						match e {
							AesGcmIncrementingNonceError::IncorrectKeyLength => todo!(),
							AesGcmIncrementingNonceError::ProcessingError => todo!(),
						}
					});
					write_handle.join().expect("Writing thread should not panic.").map_err(|e| {
						match e {
							WritingLoopError::FileWriteError => todo!(),
						}
					});
				}
			}
		}
	}

	Ok(())
}

pub enum ReadingLoopError {
	BufSend,
	BufRecv,
	FileReadError,
	Overread
}

/// When initializing the cycle by first sending from the main thread,
/// make sure to delete the sender afterwards so only the writing end can still send!
/// Tho it doesn't really matter...
/// 
/// Depending on the implementation of the corresponding processing thread,
/// you might choose to pass a File that does not point to the beginning of the file as the in_file.
/// 
/// The spacing parameter specifies the number of bytes at the end of a chunk that should not be written to
/// to leave space for auth tags or other per-chunk metadata.
/// Buffers must be consistently larger than the spacing.
/// For decryption, set it to 0.
/// 
/// tx is currently a SyncSender - since he number of buffers is determined before the actual procedure starts,
/// we know how many messages at most are going to be in existance.
/// However, we should also test the performance of a Sender.
pub fn reading_loop(
	receiver_from_writing_thread: Receiver<Box<[u8]>>,
	transmitter_to_processing_thread: SyncSender<Box<[u8]>>,
	spacing: usize,
	mut in_file: File

) -> Result<(), ReadingLoopError> {
	loop {
		let mut buf = receiver_from_writing_thread.recv().map_err(|e| {
			eprintln!("Writing thread has hung up before reading thread: {}.\nThis should not happen.", e.to_string());
			ReadingLoopError::BufRecv
		})?;

		let end_index = buf.len() - spacing; // We only write to part of the buffer and leave some space for the tag
		let bytes_read = read_up_to(&mut in_file, &mut buf[..end_index]).map_err(|e| {
			eprintln!("Error trying to read file: {}", e.to_string());
			ReadingLoopError::FileReadError
		})?;
		
		if bytes_read == end_index { // We have not yet reached EOF - most likely
			if let Err(e) = transmitter_to_processing_thread.send(buf) {
				eprintln!("Reading thread could not send buffer to processing thread: {}\nSomething has gone wrong.", e.to_string());
				return Err(ReadingLoopError::BufSend);
			}
		} else if bytes_read < end_index { // We have reached EOF - possible
			eprintln!("Reading thread reached EOF.");
			if let Err(e) = transmitter_to_processing_thread.send(truncate_box::<u8>(buf, bytes_read + spacing)) {
				eprintln!("Reading thread could not send the last buffer to processing thread: {}", e.to_string());
				eprintln!("\tDang, we almost made it.");
				return Err(ReadingLoopError::BufSend);
			}
			return Ok(());
		} else { // Should never happen
			eprintln!("Read thread has read more bytes into the buffer than fit into it.");
			return Err(ReadingLoopError::Overread);
		}
	}
}

pub enum WritingLoopError {
	FileWriteError
}

/// The spacing parameter determines the amount of bytes at the end of a buffer that should be ignored,
/// e.g. because they contain authentication tags from the ciphertext that are not part of the plaintext. 
pub fn writing_loop(
	receiver_from_processing_thread: Receiver<Box<[u8]>>,
	transmitter_to_reading_thread: SyncSender<Box<[u8]>>,
	spacing: usize,
	mut out_file: File
) -> Result<(), WritingLoopError> {
	loop {
		let buf = match receiver_from_processing_thread.recv() {
			Ok(val) => val,
			Err(e) => { // This is OK; it just means we're done. Needs to happen eventually.
				eprintln!("Processing thread has hung up: {}. Closing writing thread.", e.to_string());
				return Ok(());
			}
		};

		if let Err(e) = out_file.write_all(&(buf.as_ref()[..buf.len() - spacing])) {
			eprintln!("Error in writing thread: {}", e.to_string());
			return Err(WritingLoopError::FileWriteError);
		}

		if let Err(e) = transmitter_to_reading_thread.send(buf) {
			eprintln!("Writing thread could not send buffer to be repurposed by reading thread: {}", e.to_string());
			eprintln!("\tThis is expected to happen when the reading thread closes, which must happen at some point.");
			eprintln!("\tThe writing thread will continue.");
		}
	}
}

/// This is the same as read_exact, except if it reaches EOF it doesn't return
/// an error, and it returns the number of bytes read.
///
/// Credits to https://stackoverflow.com/a/60951593
/// 
/// For this use case, the function must guarantee that if EOF is reached,
/// the contents of the file have actually been read into the buffer.
/// read_exact() is currently implemented this way as well,
/// but since its documentation states that if EOF is reached,
/// the contents of the buffer are unspecified, this could change in the future.
/// Hence, I am using this function.
fn read_up_to(file: &mut impl std::io::Read, mut buf: &mut [u8]) -> Result<usize, std::io::Error> {
    let buf_len = buf.len();

    while !buf.is_empty() {
        match file.read(buf) {
            Ok(0) => break,
            Ok(n) => {
                let tmp = buf;
                buf = &mut tmp[n..];
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(buf_len - buf.len())
}
