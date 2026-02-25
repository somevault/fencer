use std::{fs::{self, File}, io::{Write, stdin}, path::Path, process::ExitCode};

use argon2::{Argon2, Params, Algorithm::Argon2id};
use clap::{Parser, Subcommand};
use rand_core::{OsRng, TryRngCore};

use fencer_core::*;

use crate::{constants::ArgonSaltLenType, utils::*};

mod utils;
mod constants;

/// Simple utility to password-encrypt files using AES-GCM, with a key derived using Argon2id.
#[derive(Parser)]
#[command(version, about, long_about = None)]
struct Args {
    /// Path to the file to be encrypted
    #[arg(global=true, short, long, required=false, value_hint=clap::ValueHint::FilePath)] // Global arguments mustn't be required
    input_file: String,

    /// Path to the output location. If not provided, a default value based on the input file will be used.
    #[arg(global=true, short, long, required=false)]
    output_file: Option<String>,

    /// Whether the output-file should be overridden if it already exists
    #[clap(global=true, long, action, required=false)]
    force: bool,

    /// Password with which to encrypt/decrypt the file
    #[arg(global=true, short, long, required=false)]
    key: Option<String>,

    /// Total number of buffers passed between the threads.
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
        #[arg(short, long, default_value_t = argon2::Params::DEFAULT_M_COST)]
        memory_cost: u32,

        /// Time cost / number of iterations for Argon2
        #[arg(short, long, default_value_t = argon2::Params::DEFAULT_T_COST)]
        time_cost: u32,

        /// Level of parallelism for Argon2
        #[arg(short, long, default_value_t = argon2::Params::DEFAULT_P_COST)]
        paralellism_cost: u32,

        /// Length (in bytes) of the blocks that are encrypted / decrypted at once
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

    // File I/O Errors
    InputFileMissing = 0x10,
    InputFileMaybeMissing = 0x11,

    InputFileOpenError = 0x18,
    InputFileReadError = 0x19,
    /** Should not happen */ InputFileRead_Overread = 0x1a,

    OutputFileExists = 0x20,
    OutputFileMaybeExists = 0x21,
    OutputFileCreateError = 0x28,
    OutputFileWriteError = 0x29,

    // Hashing Errors - 0x3x 
    ArgonParameterError = 0x30,
    ArgonError = 0x31,

    // For clarity, do not use any exit codes also used by the BSD sysexits (0x40 - 0x4e)

    // Processing Errors - 0x5x
    /** Not expected to occur */ Processing_InvalidParameters = 0x50,
    /** Returned when encryption/decryption fails for an unspecified reason, perhaps because the key is incorrect. */
    ProcessingError = 0x5f,

    // Do not use 0x65 (101), as it is the code returned when the program panics

    // Do not use 0x7e (126) - 0x9f (128 + 31), since those are somewhat standardized (https://tldp.org/LDP/abs/html/exitcodes.html)

    // Input file structure and deserialization Errors - 0xax, 0xbc
    /** The error returned when a file specifies "None" as the KDF. A KDF is required. */ MissingKDF = 0xa0,

    /** Not expected to occur */ Deserialization_SliceError = 0xb0,
    Deserialization_InsufficientData_Metadata_Version = 0xb1,
    Deserialization_InsufficientData_Checksum = 0xb2,
    Deserialization_InsufficientData_KDF = 0xb3,
    Deserialization_InsufficientData_Algorithm = 0xb4,

    Deserialization_InvalidData_Metadata_InputTooOld = 0xb8,
    Deserialization_InvalidData_Metadata_InputTooNew = 0xb9,
    Deserialization_InvalidData_Checksum = 0xba,
    Deserialization_InvalidData_KDF = 0xbb,
    Deserialization_InvalidData_Algorithm = 0xbc,

    // Serialization Errors - 0xcx
    /** I don't actually expect this error to ever occur. */ Serialization_SliceError = 0xc0,
    /** This error also isn't expected to occur. */ Serialization_BufferTooShort = 0xc1,

    // Threading Errors - 0xex
    ThreadSpawn_Read = 0xe0,
    ThreadSpawn_Process = 0xe1,
    ThreadSpawn_Write = 0xe2,
    InitialBufferSendError = 0xe3,

    ThreadCommunicationError = 0xef,

    // Miscellaneous - 0xfx
    RngError = 0xf0,
    CliInputError = 0xfd,
    NotImplemented = 0xfe
    // Do not use 0xff (255)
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
    let key = if let None = args.key {
        eprintln!("Enter password:");
        let mut buffer = String::new();
        stdin().read_line(&mut buffer).map_err(|e| {
            eprintln!("Failed to read CLI input: {}", e.to_string());
            FencerErrorCode::CliInputError
        })?;
        buffer
    } else {
        unsafe { args.key.unwrap_unchecked() }
    };
    let key = key.trim_end().as_bytes();

    match args.command {
        Commands::Encrypt {
            salt_length,
            memory_cost, time_cost, paralellism_cost: parallelism_cost, chunk_length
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
            let mut hashed_key = [0u8; 32];

            gen_argon2id_key_with_random_salt(
                memory_cost, time_cost, parallelism_cost,
                key,
                argon2id_salt.as_mut(), &mut hashed_key
            )?;

            let mut nonce = [0u8; 12];
            OsRng.try_fill_bytes(&mut nonce).map_err(|e| {
                eprintln!("Error trying to generate random nonce for AES-GCM: {}", e.to_string());
                FencerErrorCode::RngError
            })?;

            let algo = Algorithm::AesGcmIncrementingNonce(AesGcmIncrementingNonceVersion::V0 {
                nonce,
                chunk_len: chunk_length
            });

            let metadata = Metadata::V0 {
                confirmation: HashFunction::None,
                kdf: HashFunction::Argon2id (Argon2idVersion::V0{
                    m_cost: memory_cost,
                    t_cost: time_cost,
                    p_cost: parallelism_cost,
                    salt: argon2id_salt
                }),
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
                match e {
                    SerializationError::SliceError_Metadata => FencerErrorCode::Serialization_SliceError,
                    SerializationError::SliceError_Checksum => FencerErrorCode::Serialization_SliceError,
                    SerializationError::SliceError_KDF => FencerErrorCode::Serialization_SliceError,
                    SerializationError::SliceError_Algorithm => FencerErrorCode::Serialization_SliceError,
                    SerializationError::BufferTooShort_Checksum => FencerErrorCode::Serialization_BufferTooShort,
                    SerializationError::BufferTooShort_KDF => FencerErrorCode::Serialization_BufferTooShort,
                    SerializationError::BufferTooShort_Algorithm => FencerErrorCode::Serialization_BufferTooShort,
                }
            })?;

            output_stream.write(metadata_data.as_ref()).map_err(|e| {
                eprintln!("Error writing metadata to file: {}", e.to_string());
                FencerErrorCode::OutputFileWriteError
            })?;

            run_ouroboros::<true, 32>(
                args.buf_count,
                input_stream, output_stream,
                algo, Box::new(hashed_key) // This is inefficient, but is going to be changed anyways
            )?;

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
                eprintln!("Error constructing metadata.");
                match e {
                    DeserializationError::SliceError_Checksum => FencerErrorCode::Deserialization_SliceError,
                    DeserializationError::SliceError_KDF => FencerErrorCode::Deserialization_SliceError,
                    DeserializationError::SliceError_Algorithm => FencerErrorCode::Deserialization_SliceError,
                    DeserializationError::InsufficientData_Metadata_Version => FencerErrorCode::Deserialization_InsufficientData_Metadata_Version,
                    DeserializationError::InsufficientData_Checksum => FencerErrorCode::Deserialization_InsufficientData_Checksum,
                    DeserializationError::InsufficientData_KDF => FencerErrorCode::Deserialization_InsufficientData_KDF,
                    DeserializationError::InsufficientData_Algorithm => FencerErrorCode::Deserialization_InsufficientData_Algorithm,
                    DeserializationError::InvalidData_Metadata_IncompatibleVersion(prog_ver, data_ver) => {
                        if prog_ver < data_ver { FencerErrorCode::Deserialization_InvalidData_Metadata_InputTooNew }
                        else if prog_ver > data_ver { FencerErrorCode::Deserialization_InvalidData_Metadata_InputTooOld }
                        else { panic!("FencerCore returned an IncompatibleVersion error, \
                            but the version of the data to be decrypted does match the version of the program! \n\
                            This is not expected to happen; if it does, there is a bug in the program.") }
                    },
                    DeserializationError::InvalidData_Checksum => FencerErrorCode::Deserialization_InvalidData_Checksum,
                    DeserializationError::InvalidData_KDF => FencerErrorCode::Deserialization_InvalidData_KDF,
                    DeserializationError::InvalidData_Algorithm => FencerErrorCode::Deserialization_InvalidData_Algorithm,
                }
            })?;

            let output_stream = File::create(&output_file).map_err(|e| {
                eprintln!("Output file \"{}\" could not be created: {}", output_file, e.to_string());
                FencerErrorCode::OutputFileCreateError
            })?;

            match metadata {
                Metadata::V0 { confirmation, kdf, algorithm } => {
                    match confirmation {
                        HashFunction::None => {},
                        HashFunction::Argon2id(_) => {
                            eprintln!("Key checking is not yet implemented.");
                            return Err(FencerErrorCode::NotImplemented);
                        },
                    }

                    let mut hashed_key = [0u8; 32]; // Unnecessary write
                    kdf.hash(key, hashed_key.as_mut()).map_err(|e| {
                        match e {
                            HashingError::CalledOnNone => FencerErrorCode::MissingKDF,
                            HashingError::Argon2id_Params => FencerErrorCode::ArgonParameterError,
                            HashingError::Argon2id_Hashing => FencerErrorCode::ArgonError,
                        }
                    })?;
                    
                    run_ouroboros::<false, 32>(
                        args.buf_count,
                        input_stream, output_stream,
                        algorithm, Box::new(hashed_key) // This is inefficient, but is going to be changed anyways
                    )?;

                }
            }

            Ok(())
        }
    }
}

/// Writes the generated key into output_buf and returns the normalized m_cost, t_cost and p_cost
fn gen_argon2id_key_with_random_salt(
    m_cost: u32, t_cost: u32, p_cost: u32,
    original_key: &[u8], salt_buf: &mut [u8], output_buf: &mut [u8]
) -> Result<(), FencerErrorCode> {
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

    Ok(())
}

/// Returns the name of the output file
fn handle_io_paths_enc(input_file: &String, output_path: Option<String>, force: bool)
    -> Result<String, FencerErrorCode> {
    let output_path = if output_path.is_none() {
        let ret = input_file.clone() + ".fenc";
        eprintln!("No output file specified. Using {}.", ret);
        ret
    } else {
        unsafe { output_path.unwrap_unchecked() }
    };

    check_force(&output_path, force)?;
    Ok(output_path)
}

/// Returns the name of the output file
fn handle_io_paths_dec(input_file: &String, output_path: Option<String>, force: bool)
    -> Result<String, FencerErrorCode> {
    let output_path = if output_path.is_none() {
        let ret = if input_file.ends_with(".fenc") {
            input_file[0 .. input_file.len() - 5].to_owned()
        } else {
            input_file.clone() + ".fdec"
        };
        eprintln!("No output file specified. Using {}.", ret);
        ret
    } else {
        unsafe { output_path.unwrap_unchecked() }
    };

    check_force(&output_path, force)?;
    Ok(output_path)
}

/// Returns Ok(()) if the output file is confirmed to not exist or force is true,
/// or an Err value otherwise
fn check_force<P: AsRef<Path>>(output_file: &P, force: bool) -> Result<(), FencerErrorCode> {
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
    use std::{cmp::min, io::Read, path::PathBuf};

    #[test]
    /// Creates a temporary file with random content, encrypts it,
    /// decrypts the encrypted file to a different location,
    /// then checks whether the content of the original and decrypted files are the same.
    fn full_run() -> Result<(), String> {
        const TEST_PASSWORD: &str = "hunter2";
        const TEST_CONTENT_LENGTH: usize = 16*1024*1024; // 16 MB

        let tmp_dir = TempDir::new().expect("Temporary directory should be able to be created");
        let (in_path, encrypted_path, decrypted_path) = initialize_files::<false>(&tmp_dir, TEST_CONTENT_LENGTH);

        if let Err(e) = run(Args {
            input_file: in_path.to_str().unwrap().to_owned(),
            output_file: Some(encrypted_path.to_str().unwrap().to_owned()),
            force: false,
            key: Some(TEST_PASSWORD.to_owned()),
            buf_count: constants::DEFAULT_BUF_COUNT,
            command: Commands::Encrypt {
                salt_length: constants::DEFAULT_ARGON_SALT_LENGTH,
                memory_cost: argon2::Params::DEFAULT_M_COST,
                time_cost: argon2::Params::DEFAULT_T_COST,
                paralellism_cost: argon2::Params::DEFAULT_P_COST,
                chunk_length: constants::DEFAULT_CHUNK_LENGTH
            }
        }) {
            return Err(format!("Encryption failed: {:?}", e));
        }
        assert!(std::fs::exists(&encrypted_path).unwrap());

        if let Err(e) = run(Args {
            input_file: encrypted_path.to_str().unwrap().to_owned(),
            output_file: Some(decrypted_path.to_str().unwrap().to_owned()),
            force: false,
            key: Some(TEST_PASSWORD.to_owned()),
            buf_count: constants::DEFAULT_BUF_COUNT,
            command: Commands::Decrypt {}
        }) {
            return Err(format!("Decryption failed: {:?}", e));
        }
        assert!(std::fs::exists(&decrypted_path).unwrap());

        if same_content(&in_path, &decrypted_path) { Ok(()) } else {
            Err("Contents of original and decrypted file are not equal.".to_owned())
        }
    }

    /// Returns three temporary file locations within the temporary directory provided as the tmp_dir parameter
    /// and writes random bytes of the specified length into the first one.
    /// The generic parameter CREATE specifies whether the other two files should also be created.
    /// In any case, nothing is written to those.
    fn initialize_files<const CREATE: bool>(tmp_dir: &TempDir, content_length: usize) -> (PathBuf, PathBuf, PathBuf) {
        let in_path = tmp_dir.path().join("input");
        File::create_new(&in_path).expect("Temporary input file should not already exist");
        let encryted_path = tmp_dir.path().join("fenc");
        let decrypted_path = tmp_dir.path().join("fdec");

        if CREATE {
            File::create_new(&encryted_path).expect("Temporary input file should not already exist");
            File::create_new(&decrypted_path).expect("Temporary input file should not already exist");
        }

        let mut stream = File::options().read(false).write(true).open(&in_path)
            .expect("Temporary file should be openable and writable");
        
        // Write to input file in batches so as not to overload RAM
        let mut remaining_bytes = content_length;
        while remaining_bytes > 0 {
            const BATCH_SIZE: usize = 65536;
            let bytes_to_write = min(remaining_bytes, BATCH_SIZE);
            let mut content_batch = vec![0u8; BATCH_SIZE].into_boxed_slice();
            OsRng.try_fill_bytes(content_batch.as_mut()).expect("Test buffer should be able to be filled with random data");
            stream.write_all(content_batch.as_ref()).expect("Writing to temporary file should succeed");

            remaining_bytes -= bytes_to_write; // Should not go below 0 now
        }

        (in_path, encryted_path, decrypted_path)
    }

    /// Returns true if the contents of the files located at a and b are identical, false otherwise.
    /// Panics if any of the files don't exist.
    fn same_content(a: &PathBuf, b: &PathBuf) -> bool {
        let a_len = std::fs::metadata(a).unwrap().len();
        let b_len = std::fs::metadata(b).unwrap().len();
        if a_len != b_len {
            eprintln!("Lengths are not even equal.");
            return false;
        }

        let mut a_content = vec![0u8; a_len as usize].into_boxed_slice();
        let mut a_stream = File::open(a).unwrap();
        a_stream.read_exact(&mut a_content).unwrap();

        let mut b_content = vec![0u8; b_len as usize].into_boxed_slice();
        let mut b_stream = File::open(b).unwrap();
        b_stream.read_exact(&mut b_content).unwrap();

        a_content == b_content
    }

    #[test]
    /// Tests the functionality of the check_force() function, which handles the --force flag.
    fn check_check_force() -> Result<(), String> {
        let tmp_dir = TempDir::new().expect("Temporary directory should be able to be created");
        let out_path = tmp_dir.path().join("output");
        check_force(&out_path, false)
            .map_err(|_| { "check_force should return an Ok value when the desired output file doesn't exist."})?;

        File::create(&out_path).expect("Test file should be able to be created");
        if let Ok(_) = check_force(&out_path, false) {
            return Err("check_force should return an Err value when the desired output file already exists \
            and --force is not passed".to_owned());
        }

        check_force(&out_path, true)
            .map_err(|_| {
                "check_force should return an Ok value when the desired output file already exists, \
                but the --force flag is passed."
            })?;

        Ok(())
    }

    #[test]
    /// Tests that the default file name of a decrypted file
    /// that results from decryting an encrypted file with the default file name of an encrypted file
    /// that results from encrypting the original file is equal to the file name of the original file.
    /// This is handled by the handle_io_paths_[enc/dec]() functions. 
    fn handle_io_paths_inverse() -> Result<(), String> {
        let original_file_name = "original".to_owned();
        let encrypted_file_name = handle_io_paths_enc(&original_file_name, None, false)
            .expect("Default name of encrypted file should be valid for this test, as no files have been created.");
        let decrypted_file_name = handle_io_paths_dec(&encrypted_file_name, None, false)
            .expect("Default name of decrypted file should be valid for this test, as no files have been created.");

        if original_file_name == decrypted_file_name { Ok(()) } else {
            Err("Original file name is not equal to decrypted file name.".to_owned())
        }
    }

    // More tests:
    // Missing input file
    // Incompatible input file
    // With increasing salt length, the output length should increase by the same amount
    // Invalid Argon parameters
    // Output of Argon2id's hash_password_into() should be very different
    //   even if only a single bit of the password is swapped to ensure parameters are not written into output buffer
    // With decreasing buffer size, the length of the output file should increase
    // AES-GCM auth tag 16 bytes long?
    
    // Ciphers:
    // AES-GCM nonce-incrementing multithreaded
    // XChaCha20-Poly1305
    // STREAM
}
