use std::{fs::File, io::Write, sync::mpsc::{Receiver, SyncSender}};

use fencer_core::truncate_box;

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
/// The generic SPACING parameter specifies the number of bytes at the end of a chunk that should not be written to
/// to leave space for auth tags or other per-chunk metadata.
/// Buffers must be consistently larger than the spacing.
/// For decryption, set it to 0.
/// 
/// tx is currently a SyncSender - since he number of buffers is determined before the actual procedure starts,
/// we know how many messages at most are going to be in existance.
/// However, we should also test the performance of a Sender.
pub fn reading_loop<const SPACING: usize>(
	receiver_from_writing_thread: Receiver<Box<[u8]>>,
	transmitter_to_processing_thread: SyncSender<Box<[u8]>>,
	mut in_file: File

) -> Result<(), ReadingLoopError> {
	// eprintln!("Started reading loop");
	loop {
		// eprintln!("Reading thread waiting for buffer.");
		let mut buf = receiver_from_writing_thread.recv().map_err(|e| {
			eprintln!("Writing thread has hung up before reading thread: {}.\nThis should not happen.", e.to_string());
			ReadingLoopError::BufRecv
		})?;

		// eprintln!("Reading thread received buffer of length {}. Filling with data from file...", buf.len());

		let end_index = buf.len() - SPACING; // We only write to part of the buffer and leave some space for the tag
		let bytes_read = read_up_to(&mut in_file, &mut buf[..end_index]).map_err(|e| {
			eprintln!("Error trying to read file: {}", e.to_string());
			ReadingLoopError::FileReadError
		})?;

		// eprintln!("Reading thread has filled buffer. Sending...");
		
		if bytes_read == end_index { // We have not yet reached EOF - most likely
			if let Err(e) = transmitter_to_processing_thread.send(buf) {
				eprintln!("Reading thread could not send buffer to processing thread: {}\nSomething has gone wrong.", e.to_string());
				return Err(ReadingLoopError::BufSend);
			}
		} else if bytes_read < end_index { // We have reached EOF - possible
			eprintln!("Reading thread reached EOF.");
			if let Err(e) = transmitter_to_processing_thread.send(truncate_box::<u8>(buf, bytes_read + SPACING)) {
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

/// The generic SPACING parameter determines the amount of bytes at the end of a buffer that should be ignored,
/// e.g. because they contain authentication tags from the ciphertext that are not part of the plaintext. 
pub fn writing_loop<const SPACING: usize>(
	receiver_from_processing_thread: Receiver<Box<[u8]>>,
	transmitter_to_reading_thread: SyncSender<Box<[u8]>>,
	mut out_file: File
) -> Result<(), WritingLoopError> {
	// eprintln!("Started writing loop.");
	loop {
		// eprintln!("Writing thread waiting for buffer.");
		let buf = match receiver_from_processing_thread.recv() {
			Ok(val) => val,
			Err(e) => { // This is OK; it just means we're done. Needs to happen eventually.
				eprintln!("Processing thread has hung up: {}. Closing writing thread.", e.to_string());
				return Ok(());
			}
		};

		// eprintln!("Writing thread received buffer. Writing...");

		if let Err(e) = out_file.write_all(&(buf.as_ref()[..buf.len() - SPACING])) {
			eprintln!("Error in writing thread: {}", e.to_string());
			return Err(WritingLoopError::FileWriteError);
		}
		
		// eprintln!("Writing thread has written. Sending buffer.");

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
