use std::{fs::{self, File}, io::Write, process::ExitCode, sync::mpsc, thread::Builder};

use argon2::{Argon2, Params, Algorithm::Argon2id};
use clap::{Parser, Subcommand};
use rand_core::{OsRng, TryRngCore};

use fencer_core::*;

use crate::{constants::ArgonSaltLenType, utils::*};

mod utils;
mod constants;

/// Simple utility to password-encrypt files using AES-GCM, with a key derived using Argon2id.
#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
struct Args {
    /// Path to the file to be encrypted
    #[arg(global=true, short, long, required=false, value_hint=clap::ValueHint::FilePath)] // Global arguments mustn't be required
    input_file: String,

    /// Path to the output location
    #[arg(global=true, short, long, required=false)]
    output_file: Option<String>,

    /// Whether the output-file should be overridden if it already exists
    #[clap(global=true, long, action, required=false)]
    force: bool,

    /// Password with which to encrypt/decrypt the file
    #[arg(global=true, short, long, required=false)]
    key: String,

    /// Total number of buffers passed between the threads. Default: 16.
    #[arg(global=true, long, required=false, default_value_t=constants::DEFAULT_BUF_COUNT)]
    buf_count: constants::BufCountType,

    #[command(subcommand)]
    command: Commands
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Encrypts a file
    Encrypt {
        /// Length of the randomly generated salt Argon2 uses to derive the key from the password, in bytes
        #[arg(short, long, default_value_t = constants::DEFAULT_ARGON_SALT_LENGTH)]
        salt_length: ArgonSaltLenType,

        /// Memory cost for Argon2
        #[arg(short, long)]
        memory_cost: Option<u32>,

        /// Time cost / number of iterations for Argon2
        #[arg(short, long)]
        time_cost: Option<u32>,

        /// Level of parallelism for Argon2
        #[arg(short, long)]
        paralellism_cost: Option<u32>,

        /// Length (in bytes) of the blocks that are encrypted / decrypted at once.
        #[arg(short, long, default_value_t = constants::DEFAULT_CHUNK_LENGTH)]
        chunk_length: constants::ChunkLenType,
    },

    /// Decrypts a file
    Decrypt {}
}

#[allow(non_camel_case_types)]
#[derive(Debug)]
enum FencerErrorCode {
    // 0 - Success
    // 2 - clap error

    // I/O Errors
    InputFileMissing = 0x10,
    InputFileMaybeMissing = 0x11,
    //InputFileMedadataError = 0x12,
    InputFileOpenError = 0x18,
    //InputFileReadError = 0x19,
    //InputFileIncompatibleVersion = 0x1a,
    InputFileMissingKDF = 0x1b,

    OutputFileExists = 0x20,
    OutputFileMaybeExists = 0x21,
    OutputFileCreateError = 0x28,
    OutputFileWriteError = 0x29,

    MetadataError = 0x30,
    //MetadataSerializeError = 0x31,

    // For clarity, do not use any exit codes also used by the BSD sysexits (0x40 - 0x4e)

    ArgonParameterError = 0x50,
    ArgonError = 0x5f,

    // Miscellaneous - 0x6x
    // Do not use 0x65 (101), as it is the code returned when the program panics
    RngError = 0x60,

    //AesError = 0x6f,

    // Do not use 0x7e (126) - 0x9f (128 + 31), since those are somewhat standardized (https://tldp.org/LDP/abs/html/exitcodes.html)

    // Maybe split (de)serialization errors into where they occurred?
    // So "KDF" or "Checksum" instead of "HashFunction"

    // Serialization Errors - 0xax
    Serialization_SliceError_Metadata = 0xa0,
    Serialization_SliceError_HashFunction = 0xa1,
    Serialization_SliceError_Algorithm = 0xa2,
    Serialization_BufferTooShort_HashFunction = 0xa3,
    Serialization_BufferTooShort_Algorithm = 0xa4,
    
    // Deserialization Errors - 0xbx
    Deserialization_InsufficientData_Metadata_Version = 0xb0,
    Deserialization_InsufficientData_HashFunction_Type = 0xb1,
    Deserialization_InsufficientData_HashFunction_Internal = 0xb2,
    Deserialization_InsufficientData_Algorithm_Type = 0xb3,
    Deserialization_InsufficientData_Algorithm_Internal = 0xb4,

    Deserialization_InvalidData_Metadata_IncompatibleVersion = 0xb8,
    Deserialization_InvalidData_HashFunction_InvalidType = 0xb9,
    Deserialization_InvalidData_Algorithm_InvalidType = 0xba,

    // Miscellaneous - 0xfx
    // Do not use 0xff (255)
    InputTooOld = 0xf0,
    InputTooNew = 0xf1,
    NotImplemented = 0xfe
}
impl FencerErrorCode {
    const fn from_core_error(e: CoreError) -> Self {
        match e {
            CoreError::Serialize_SliceError_Metadata => Self::Serialization_SliceError_Metadata,
            CoreError::Serialize_SliceError_HashFunction => Self::Serialization_SliceError_HashFunction,
            CoreError::Serialize_SliceError_Algorithm => Self::Serialization_SliceError_Algorithm,
            CoreError::Serialize_BufferTooShort_HashFunction => Self::Serialization_BufferTooShort_HashFunction,
            CoreError::Serialize_BufferTooShort_Algorithm => Self::Serialization_BufferTooShort_Algorithm,
            CoreError::Deserialize_InsufficientData_Metadata_Version => Self::Deserialization_InsufficientData_Metadata_Version,
            CoreError::Deserialize_InsufficientData_HashFunction_Type => Self::Deserialization_InsufficientData_HashFunction_Type,
            CoreError::Deserialize_InsufficientData_HashFunction_Argon2id_Params => Self::Deserialization_InsufficientData_HashFunction_Internal,
            CoreError::Deserialize_InsufficientData_HashFunction_Argon2id_Salt => Self::Deserialization_InsufficientData_HashFunction_Internal,
            CoreError::Deserialize_InsufficientData_Algorithm_Type => Self::Deserialization_InsufficientData_Algorithm_Type,
            CoreError::Deserialize_InsufficientData_Algorithm_AesGcmIncrementingNonce_Data => Self::Deserialization_InsufficientData_Algorithm_Internal,
            CoreError::Deserialize_InvalidData_Metadata_IncompatibleVersion(program_version, data_version) => {
                if program_version < data_version { Self::InputTooNew }
                else if program_version > data_version { Self::InputTooOld }
                else { panic!("Returned incompatible version error, but the versions of the program and the data do match!") }
            },
            CoreError::Deserialize_InvalidData_HashFunction_InvalidType => Self::Deserialization_InvalidData_HashFunction_InvalidType,
            CoreError::Deserialize_InvalidData_Algorithm_InvalidType => Self::Deserialization_InvalidData_Algorithm_InvalidType,
        }
    }
}

fn main() -> ExitCode {
    return match run(Args::parse()) {
        Ok(_) => {
            eprintln!("Done.");
            ExitCode::SUCCESS
        },
        Err(code) => ExitCode::from(code as u8),
    };
}

// Functionality is not directly implemented in main() so we can return a Result<(), FencerErrorCode> and use the ? operator here.
// We can't return a Result<(), FencerErrorCode> from main() since that wouldn't let us control the exit code of the program as a whole:
// It would return the same exit code (1) in case of an error, regardless of error's type.
fn run(args: Args) -> Result<(), FencerErrorCode> {
    match args.command {
        Commands::Encrypt {
            salt_length,
            memory_cost, time_cost, paralellism_cost, chunk_length
        } => {
            let output_file = handle_io_paths_enc(&args.input_file, args.output_file, args.force)?;

            if !fs::exists(&args.input_file).map_err(|e| {
                eprintln!("Could not check whether input file \"{}\" exists: {}", args.input_file, e.to_string());
                FencerErrorCode::InputFileMaybeMissing
            })? {
                eprintln!("Input file \"{}\" does not exist.", args.input_file);
                return Err(FencerErrorCode::InputFileMissing);
            };

            let mut argon2id_salt = vec![0u8; salt_length as usize].into_boxed_slice();
            let mut argon_output = [0u8; 32];

            let (m_cost, t_cost, p_cost) = gen_argon2id_key_with_random_salt(
                memory_cost, time_cost, paralellism_cost,
                args.key.as_bytes(),
                argon2id_salt.as_mut(), &mut argon_output
            )?;

            let mut nonce = [0u8; 12];
            OsRng.try_fill_bytes(&mut nonce).map_err(|e| {
                eprintln!("Error trying to generate random nonce for AES-GCM: {}", e.to_string());
                FencerErrorCode::RngError
            })?;

            let algo = Algorithm::AesGcmIncrementingNonce {
                nonce: nonce,
                chunk_len: chunk_length
            };

            let metadata = Metadata::V0 {
                confirmation: HashFunction::None,
                kdf: HashFunction::Argon2id {
                    m_cost: m_cost,
                    t_cost: t_cost,
                    p_cost: p_cost,
                    salt: argon2id_salt
                },
                algorithm: algo.clone()
            };

            let input_stream = File::open(&args.input_file).map_err(|e| {
                eprintln!("Input file \"{}\" could not be opened: {}", args.input_file, e.to_string());
                FencerErrorCode::InputFileOpenError
            })?;

            let mut output_stream = File::create(&output_file).map_err(|e| {
                eprintln!("Output file \"{}\" could not be created: {}", output_file, e.to_string());
                FencerErrorCode::OutputFileCreateError
            })?;

            let metadata_data = metadata.to_buf().map_err(|e| {
                eprintln!("Error serializing metadata (this should not happen).");
                FencerErrorCode::from_core_error(e)
            })?;

            output_stream.write(metadata_data.as_ref()).map_err(|e| {
                eprintln!("Error writing metadata to file: {}", e.to_string());
                FencerErrorCode::OutputFileWriteError
            })?;

            let (to_proc_thread, from_reading_thread) = mpsc::sync_channel::<Box<[u8]>>(args.buf_count as usize);
            let (to_writing_thread, from_proc_thread) = mpsc::sync_channel::<Box<[u8]>>(args.buf_count as usize);
            let (to_reading_thread, from_writing_thread) = mpsc::sync_channel::<Box<[u8]>>(args.buf_count as usize);

            let read_handle = Builder::new().name("Reading thread".to_owned()).spawn(move || {
                reading_loop::<16>(from_writing_thread, to_proc_thread, input_stream)
            }).unwrap();

            // We need to send the initial buffers into the system
            for _ in 1..args.buf_count {
                let buf = vec![0u8; chunk_length as usize].into_boxed_slice();
                to_reading_thread.send(buf).unwrap_or_else(|e| {
                    eprintln!("Sending initial buffer to reading thread failed: {}", e);
                    eprintln!("This could be due to the reading thread already having reached EOF.");
                    eprintln!("The program will continue as normal.");
                });
            }

            let proc_handle = Builder::new().name("Encrypting thread".to_owned()).spawn(move || {
                encrypting_loop::<16>(from_reading_thread.iter(), &|buf| {
                    // eprintln!("Encrypting callback called");
                    to_writing_thread.send(buf).expect("Writing thread should not close before processing thread");
                },
                algo, &argon_output)
            }).unwrap();

            let write_handle = Builder::new().name("Writing thread".to_owned()).spawn(move || {
                writing_loop::<0>(from_proc_thread, to_reading_thread, output_stream)
            }).unwrap();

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

            Ok(())
        },

        Commands::Decrypt {} => {
            let output_file = handle_io_paths_dec(&args.input_file, args.output_file, args.force)?;

            if !fs::exists(&args.input_file).map_err(|e| {
                eprintln!("Could not check whether input file \"{}\" exists: {}", args.input_file, e.to_string());
                FencerErrorCode::InputFileMaybeMissing
            })? {
                eprintln!("Input file \"{}\" does not exist.", args.input_file);
                return Err(FencerErrorCode::InputFileMissing);
            };

            let mut input_stream = File::open(&args.input_file).map_err(|e| {
                eprintln!("Input file \"{}\" could not be opened: {}", args.input_file, e.to_string());
                FencerErrorCode::InputFileOpenError
            })?;

            let metadata = Metadata::from_source(&mut input_stream).map_err(|e| {
                let e = FencerErrorCode::from_core_error(e);
                eprintln!("Error constructing metadata: {:?}", e);
                e
            })?;

            let output_stream = File::create(&output_file).map_err(|e| {
                eprintln!("Output file \"{}\" could not be created: {}", output_file, e.to_string());
                FencerErrorCode::OutputFileCreateError
            })?;

            match metadata {
                Metadata::V0 { confirmation, kdf, algorithm } => {
                    match confirmation {
                        HashFunction::None => {},
                        HashFunction::Argon2id { m_cost: _, t_cost: _, p_cost: _, salt: _ } => {
                            eprintln!("Key checking is not yet implemented.");
                            return Err(FencerErrorCode::NotImplemented);
                        },
                    }

                    let mut key = [0u8; 32]; // Unnecessary write

                    // Todo: Put this in the Algorithm struct itself
                    match kdf {
                        HashFunction::None => {
                            eprintln!("Key derivation function is needed, but input file doesn't specify one.");
                            return Err(FencerErrorCode::InputFileMissingKDF);
                        },
                        HashFunction::Argon2id { m_cost, t_cost, p_cost, salt } => {
                            Argon2::new(Argon2id, argon2::Version::V0x13,
                                Params::new(m_cost, t_cost, p_cost, None).map_err(|e| {
                                    eprintln!("Failed to create Argon2 parameter instance: {}", e.to_string());
                                    FencerErrorCode::ArgonError
                                })?
                            ).hash_password_into(args.key.as_bytes(), salt.as_ref(), &mut key).map_err(|e| {
                                eprintln!("Failed to derive key with Argon2id: {}", e.to_string());
                                FencerErrorCode::ArgonError
                            })?;
                        },
                    };
                    
                    match algorithm {
                        Algorithm::AesGcmIncrementingNonce { nonce: _, chunk_len } => {
                            eprintln!("Starting decryption with chunk length of {}", chunk_len);

                            let (to_proc_thread, from_reading_thread) = mpsc::sync_channel::<Box<[u8]>>(args.buf_count as usize);
                            let (to_writing_thread, from_proc_thread) = mpsc::sync_channel::<Box<[u8]>>(args.buf_count as usize);
                            let (to_reading_thread, from_writing_thread) = mpsc::sync_channel::<Box<[u8]>>(args.buf_count as usize);

                            let read_handle = Builder::new().name("Reading thread".to_owned()).spawn(move || {
                                reading_loop::<0>(from_writing_thread, to_proc_thread, input_stream)
                            }).unwrap();

                            // We need to send the initial buffers into the system
                            for _ in 1..args.buf_count {
                                let buf = vec![0u8; chunk_len as usize].into_boxed_slice();
                                to_reading_thread.send(buf).unwrap();
                            }

                            let proc_handle = Builder::new().name("Decrypting thread".to_owned()).spawn(move || {
                                decrypting_loop::<16>(from_reading_thread.iter(), &|buf| {
                                    to_writing_thread.send(buf).expect("Writing thread should not close before processing thread");
                                },
                                algorithm, &key)
                            }).unwrap();

                            let write_handle = Builder::new().name("Writing thread".to_owned()).spawn(move || {
                                writing_loop::<16>(from_proc_thread, to_reading_thread, output_stream)
                            }).unwrap();

                            read_handle.join().expect("Reading thread should not panic.").map_err(|e| {
                                match e {
                                    ReadingLoopError::BufSend => todo!(),
                                    ReadingLoopError::BufRecv => todo!(),
                                    ReadingLoopError::FileReadError => todo!(),
                                    ReadingLoopError::Overread => todo!(),
                                }
                            });
                            proc_handle.join().expect("Decryption thread should not panic.").map_err(|e| {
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
                        },
                    }

                }
            }

            Ok(())
        }
    }
}

/// Writes the generated key into output_buf and returns the normalized m_cost, t_cost and p_cost
fn gen_argon2id_key_with_random_salt(
    m_cost: Option<u32>, t_cost: Option<u32>, p_cost: Option<u32>,
    original_key: &[u8], salt_buf: &mut [u8], output_buf: &mut [u8]
) -> Result<(u32, u32, u32), FencerErrorCode> {
    let default_params = &Params::default();

    let m_cost = m_cost.unwrap_or_else(|| default_params.m_cost());
    let t_cost = t_cost.unwrap_or_else(|| default_params.t_cost());
    let p_cost = p_cost.unwrap_or_else(|| default_params.p_cost());

    let params = Params::new(m_cost, t_cost, p_cost, Some(output_buf.len()))
        .map_err(|e| {
            eprintln!("Could not instantiate this combination of Argon2 parameters: {}", e.to_string());
            FencerErrorCode::ArgonParameterError
        })?;

    let instance = Argon2::new(Argon2id, argon2::Version::V0x13, params);

    if let Err(e) = OsRng.try_fill_bytes(salt_buf) {
        eprintln!("Failed to generate random salt for Argon2id: {}", e.to_string());
        return Err(FencerErrorCode::RngError);
    }

    if let Err(e) = instance.hash_password_into(original_key, salt_buf, output_buf) {
        eprintln!("Error deriving key from password: {}", e.to_string());
        return Err(FencerErrorCode::ArgonError);
    }

    return Ok((m_cost, t_cost, p_cost));
}

fn handle_io_paths_enc(input_file: &String, output_file: Option<String>, force: bool)
    -> Result<String, FencerErrorCode> {
    let output_file = if output_file.is_none() {
        let ret = input_file.clone() + ".fenc";
        eprintln!("No output file specified. Using {}.", ret);
        ret
    } else {
        unsafe { output_file.unwrap_unchecked() }
    };

    check_force(&output_file, force)?;
    Ok(output_file)
}

fn handle_io_paths_dec(input_file: &String, output_file: Option<String>, force: bool)
    -> Result<String, FencerErrorCode> {
    let output_file = if output_file.is_none() {
        let ret = if input_file.ends_with(".fenc") {
            input_file[0 .. input_file.len() - 5].to_owned()
        } else {
            input_file.clone() + ".fdec"
        };
        eprintln!("No output file specified. Using {}.", ret);
        ret
    } else {
        unsafe { output_file.unwrap_unchecked() }
    };

    check_force(&output_file, force)?;
    Ok(output_file)
}

fn check_force(output_file: &String, force: bool) -> Result<(), FencerErrorCode> {
    if !force && match fs::exists(output_file) {
        Ok(res) => res,
        Err(e) => {
            eprintln!("Could not determine whether output file exists: {}", e.to_string());
            eprintln!("Pass --force to ignore and create the file.");
            return Err(FencerErrorCode::OutputFileMaybeExists);
        },
    } {
        eprintln!("Output file already exists. Pass option --force to overwrite.");
        return Err(FencerErrorCode::OutputFileExists);
    } else {
        return Ok(());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use tempfile::TempDir;
    use std::{io::Read, path::PathBuf};

    #[test]
    fn full_run() {
        const PASSWORD: &str = "hunter2";
        const TEST_CONTENT_LENGTH: usize = 65536;

        let tmp_dir = TempDir::new().expect("Temporary directory should be able to be created for testing");
        let in_path = tmp_dir.path().join("input");
        let encryted_path = tmp_dir.path().join("encrypted");
        let decrypted_path = tmp_dir.path().join("decrypted");
        let test_content: &mut [u8; TEST_CONTENT_LENGTH] = &mut [0; TEST_CONTENT_LENGTH];
        OsRng.try_fill_bytes(test_content).expect("Test buffer should be filled with random data");
        fs::write(&in_path, test_content).expect("Test buffer should be able to be written to file");

        run(Args {
            input_file: in_path.to_str().unwrap().to_owned(),
            output_file: Some(encryted_path.to_str().unwrap().to_owned()),
            force: false,
            key: PASSWORD.to_owned(),
            buf_count: 16,
            command: Commands::Encrypt {
                salt_length: constants::DEFAULT_ARGON_SALT_LENGTH,
                memory_cost: None,
                time_cost: None,
                paralellism_cost: None,
                chunk_length: constants::DEFAULT_CHUNK_LENGTH
            }
        }).expect("Encryption failed");
        assert!(std::fs::exists(&encryted_path).unwrap());

        run(Args {
            input_file: encryted_path.to_str().unwrap().to_owned(),
            output_file: Some(decrypted_path.to_str().unwrap().to_owned()),
            force: false,
            key: PASSWORD.to_owned(),
            buf_count: 16,
            command: Commands::Decrypt {}
        }).expect("Decryption failed");
        assert!(std::fs::exists(&decrypted_path).unwrap());

        assert!(same_content(&in_path, &decrypted_path));
    }

    fn same_content(a: &PathBuf, b: &PathBuf) -> bool {
        let a_len = std::fs::metadata(a).unwrap().len();
        let mut a_content: Vec<u8> =  Vec::with_capacity(a_len as usize);
        let mut a_stream = File::open(a).unwrap();
        a_stream.read_exact(&mut a_content).unwrap();

        let b_len = std::fs::metadata(b).unwrap().len();
        let mut b_content: Vec<u8> =  Vec::with_capacity(b_len as usize);
        let mut b_stream = File::open(b).unwrap();
        b_stream.read_exact(&mut b_content).unwrap();

        a_content == b_content
    }

    // More tests for:
    // Filename after encrypting and decrypting should be identical to original filename
    // --force and existing output file
    // Missing input file
    // Incompatible input file
    // With increasing salt length, the output length should increase by the same amount
    // Invalid Argon parameters
    // Output of Argon2id's hash_password_into() should be very different
    //   even if only a single bit of the password is swapped to ensure parameters are not written into output buffer
    // With decreasing buffer size, the length of the output file should increase
    // AES-GCM auth tag 16 bytes long?
    // AES-GCM cipher should yield different ciphertexts,
    //  even with the same nonce, key, and plaintext,
    //  if the text it has encrypted before is 
    
    // For cyphers:
    // AES-GCM nonce-incrementing (multithreaded?)
    // XChaCha20-Poly1305
    // STREAM
}
