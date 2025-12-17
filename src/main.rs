use std::{fs::{self, File}, io::{Read, Write}, mem, process::{ExitCode, Termination}};

use aes_gcm::{Aes256Gcm, KeyInit, aead::AeadMutInPlace};
use argon2::{Argon2, Params};
use clap::{Parser, Subcommand};
use rand_core::{OsRng, TryRngCore};

const VERSION_NUMBER: u16 = 0;
const AES_KEYLENGTH: usize = 32;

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

    /// Key with which to encrypt/decrypt the file
    #[arg(global=true, short, long, required=false)]
    password: String,

    #[command(subcommand)]
    command: Commands
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Encrypts a file
    Encrypt {
        /// Length of the randomly generated salt Argon2 uses to derive the key from the password, in bytes
        #[arg(short, long, default_value_t = 16)]
        salt_length: u8,

        /// Memory cost for Argon2
        #[arg(short, long)]
        memory_cost: Option<u32>,

        /// Time cost / number of iterations for Argon2
        #[arg(short, long)]
        time_cost: Option<u32>,

        /// Level of parallelism for Argon2
        #[arg(short, long)]
        lanes: Option<u32>,
    },

    /// Decrypts a file
    Decrypt {}
}

struct BufferLayout {
    salt_length: u8,
    plaintext_length: usize,
}

#[allow(dead_code)]
impl BufferLayout { // Refer to README for packet structure
    const VERSION_WIDTH: usize = 2;
    const SALT_LENGTH_WIDTH: usize = 1;
    const M_COST_WIDTH: usize = 4;
    const T_COST_WIDTH: usize = 4;
    const P_COST_WIDTH: usize = 4;
    const NONCE_WIDTH: usize = 12;
    const AUTH_TAG_WIDTH: usize = 16;

    const fn get_format_start_index() -> usize {0}
    const fn get_format_end_index() -> usize {Self::get_format_start_index() + Self::VERSION_WIDTH}
    const fn get_salt_length_start_index() -> usize {Self::get_format_end_index()}
    const fn get_salt_length_end_index() -> usize {Self::get_salt_length_start_index() + Self::SALT_LENGTH_WIDTH}
    const fn get_m_cost_start_index() -> usize {Self::get_salt_length_end_index()}
    const fn get_m_cost_end_index() -> usize {Self::get_m_cost_start_index() + Self::M_COST_WIDTH}
    const fn get_t_cost_start_index() -> usize {Self::get_m_cost_end_index()}
    const fn get_t_cost_end_index() -> usize {Self::get_t_cost_start_index() + Self::T_COST_WIDTH}
    const fn get_p_cost_start_index() -> usize {Self::get_t_cost_end_index()}
    const fn get_p_cost_end_index() -> usize {Self::get_p_cost_start_index() + Self::P_COST_WIDTH}
    const fn get_salt_start_index() -> usize {Self::get_p_cost_end_index()}
    const fn get_salt_end_index(&self) -> usize {Self::get_salt_start_index() + self.salt_length as usize}
    const fn get_nonce_start_index(&self) -> usize {Self::get_salt_end_index(&self)}
    const fn get_nonce_end_index(&self) -> usize {Self::get_nonce_start_index(&self) + Self::NONCE_WIDTH}
    const fn get_content_start_index(&self) -> usize {Self::get_nonce_end_index(&self)}
    const fn get_content_end_index(&self) -> usize {Self::get_content_start_index(&self) + self.plaintext_length}
    const fn get_auth_tag_start_index(&self) -> usize {Self::get_content_end_index(&self)}
    const fn get_auth_tag_end_index(&self) -> usize {Self::get_auth_tag_start_index(&self) + Self::AUTH_TAG_WIDTH}
    const fn get_whole_size(&self) -> usize {Self::get_auth_tag_end_index(&self)}

    const fn get_plaintext_length(whole_length: usize, salt_length: u8) -> usize {
        whole_length - Self::VERSION_WIDTH - Self::SALT_LENGTH_WIDTH
        - Self::M_COST_WIDTH - Self::T_COST_WIDTH - Self::P_COST_WIDTH
        - salt_length as usize - Self::NONCE_WIDTH - Self::AUTH_TAG_WIDTH
    }
}

#[allow(dead_code)]
enum FencerExitCode {
    Success = 0x00,

    InputFileMissing = 0x10,
    InputFileMaybeMissing = 0x11,
    InputFileMetadataError = 0x12,
    InputFileOpenError = 0x18,
    InputFileReadError = 0x19,
    InputFileIncompatibleVersion = 0x1a,

    OutputFileExists = 0x20,
    OutputFileMaybeExists = 0x21,
    OutputFileWriteError = 0x28,

    // For clarity, do not use any exit codes also used by the BSD sysexits (0x40 - 0x4e)

    ArgonError = 0x5f,

    AesError = 0x6f,

    // Miscellaneous
    RngError = 0xf0,
    ImplementationError = 0xfe, // For stuff that should never logically happen
    UnknownError = 0xff
}

impl Termination for FencerExitCode {
    fn report(self) -> ExitCode {
        ExitCode::from(self as u8)
    }
}

fn main() -> FencerExitCode {
    let args = Args::parse();

    match args.command {
        Commands::Encrypt {
            salt_length,
            memory_cost, time_cost, lanes
        } => {
            let output_file = match handle_io_paths_enc(&args.input_file, args.output_file, args.force) {
                Ok(val) => val,
                Err(exit_code) => { return exit_code; }
            };

            if !match fs::exists(&args.input_file) {
                Ok(val) => val,
                Err(e) => {
                    eprintln!("Could not check whether input file \"{}\" exists: {}", args.input_file, e.to_string());
                    return FencerExitCode::InputFileMaybeMissing;
                },
            } {
                eprintln!("Input file \"{}\" does not exist.", args.input_file);
                return FencerExitCode::InputFileMissing;
            };

            let input_size = match std::fs::metadata(&args.input_file) {
                Ok(val) => val.len() as usize,
                Err(e) => {
                    eprintln!("Could not read size of input file \"{}\": {}", args.input_file, e.to_string());
                    return FencerExitCode::InputFileMetadataError;
                }
            };

            let provider = BufferLayout { salt_length, plaintext_length: input_size };

            let mut buffer = gen_buffer(provider.get_whole_size());

            let mut file_stream = match File::open(&args.input_file) {
                Ok(val) => val,
                Err(e) => {
                    eprintln!("Input file \"{}\" could not be opened: {}", args.input_file, e.to_string());
                    return FencerExitCode::InputFileOpenError;
                }
            };

            if let Err(e) = file_stream.read_exact(&mut buffer
                [provider.get_content_start_index() .. provider.get_content_end_index()]) {
                eprintln!("Error reading input file \"{}\": {}", args.input_file, e.to_string());
                return FencerExitCode::InputFileReadError;
            }

            let custom = match gen_argon2id_instance(memory_cost, time_cost, lanes, Some(AES_KEYLENGTH)) {
                Ok(val) => val,
                Err(exit_code) => { return exit_code; }
            };

            if let Err(exit_code) = write_metadata(salt_length, custom.params(), &mut buffer) {
                eprintln!("Failed to write metadata to output file.");
                return exit_code;
            }

            let mut argon_output = [0u8; AES_KEYLENGTH];
            if let Err(exit_code) = gen_key_from_argon2id_with_random_salt(
                &custom, args.password.as_bytes(),
                &mut buffer[BufferLayout::get_salt_start_index() .. provider.get_salt_end_index()],
                &mut argon_output
            ) {
                return exit_code;
            };

            let (first_buffer_part, last_buffer_part) = buffer.split_at_mut(provider.get_content_start_index());
            let mut nonce = &mut first_buffer_part[provider.get_nonce_start_index() .. provider.get_nonce_end_index()];
            if let Err(e) = OsRng.try_fill_bytes(&mut nonce) {
                eprintln!("Failed to generate random data for AES nonce: {}", e.to_string());
                return FencerExitCode::RngError;
            }

            let mut content_vec = unsafe {
                // There are a few things that need to be made sure for this to work.
                    // - content_vec must be manually dropped, since it owns memory that is already owned by buffer.
                    // - content_vec must never have its capacity increased, as that would necessitate a reallocation,
                    //   thus freeing memory that is still owned by buffer.
                    //   The capacity must always be sufficient to hold the entire ciphertext generated by Aes256Gcm::encrypt_in_place().
                    // - Conversely, the capacity of content_vec must not be so large
                    //   that parts of it lie outside of memory area also owned by buffer,
                    //   as that would result in a buffer overflow.
                // All in all, this code's safety rests on the assumption that the authentication tag generated by
                //   Aes256Gcm is always 16 bytes long, and that encrypt_in_place() does not try to reallocate the vector.
                Vec::from_raw_parts(last_buffer_part.as_mut_ptr(), input_size, input_size + BufferLayout::AUTH_TAG_WIDTH)
                // We need to do this because encrypt_in_place only takes vectors, not slices, and we want to avoid copying.
            };

            if let Err(e) = Aes256Gcm::new(&argon_output.into()).encrypt_in_place(
                (&*nonce).into(), &[0; 0], &mut content_vec
            ) {
                eprintln!("Failed to encrypt data: {}", e.to_string());
                mem::forget(content_vec);
                return FencerExitCode::AesError;
            }

            mem::forget(content_vec);

            if let Err(e) = fs::write(&output_file, buffer) {
                eprintln!("Could not write to output file \"{}\": {}", output_file, e.to_string());
                return FencerExitCode::OutputFileWriteError;
            }

            return FencerExitCode::Success;
        },

        Commands::Decrypt {} => {
            let output_file = match handle_io_paths_dec(&args.input_file, args.output_file, args.force) {
                Ok(val) => val,
                Err(exit_code) => { return exit_code; }
            };

            if !fs::exists(&args.input_file).expect("Could not check whether input file exists") {
                eprintln!("Input file \"{}\" does not exist.", args.input_file);
                return FencerExitCode::InputFileMissing;
            };

            let whole_input_size = match std::fs::metadata(&args.input_file) {
                Ok(val) => val.len() as usize,
                Err(e) => {
                    eprintln!("Could not read size of input file \"{}\": {}", args.input_file, e.to_string());
                    return FencerExitCode::InputFileMetadataError;
                }
            };

            let mut whole_buffer = gen_buffer(whole_input_size);

            let mut file_stream = match File::open(&args.input_file) {
                Ok(val) => val,
                Err(e) => {
                    eprintln!("Input file \"{}\" could not be opened: {}", args.input_file, e.to_string());
                    return FencerExitCode::InputFileOpenError;
                }
            };
            
            if let Err(e) = file_stream.read_exact(&mut whole_buffer) {
                eprintln!("Error reading input file \"{}\": {}", args.input_file, e.to_string());
                return FencerExitCode::InputFileReadError;
            }

            if match read_from_buffer_u16(&whole_buffer
                [BufferLayout::get_format_start_index() ..  BufferLayout::get_format_end_index()]) {
                Ok(val) => val,
                Err(exit_code) => { return exit_code; }
            } != VERSION_NUMBER {
                eprintln!("This file is not valid or was created using a newer version of the program.");
                return FencerExitCode::InputFileIncompatibleVersion;
            }

            let salt_length = match read_from_buffer_u8(&whole_buffer
                [BufferLayout::get_salt_length_start_index() ..  BufferLayout::get_salt_length_end_index()]) {
                Ok(val) => val,
                Err(exit_code) => { return exit_code; }
            };

            let m_cost = match read_from_buffer_u32(&whole_buffer
                [BufferLayout::get_m_cost_start_index() .. BufferLayout::get_m_cost_end_index()]) {
                Ok(val) => val,
                Err(exit_code) => { return exit_code; }
            };
            
            let t_cost = match read_from_buffer_u32(&whole_buffer
                [BufferLayout::get_t_cost_start_index() .. BufferLayout::get_t_cost_end_index()]) {
                Ok(val) => val,
                Err(exit_code) => { return exit_code; }
            };
            
            let p_cost = match read_from_buffer_u32(&whole_buffer
                [BufferLayout::get_p_cost_start_index() .. BufferLayout::get_p_cost_end_index()]) {
                Ok(val) => val,
                Err(exit_code) => { return exit_code; }
            };
            
            let this_layout = BufferLayout {salt_length,
                plaintext_length: BufferLayout::get_plaintext_length(whole_input_size, salt_length)};

            let salt = &whole_buffer[BufferLayout::get_salt_start_index() .. this_layout.get_salt_end_index()];

            let argon2instance = Argon2::new(
                argon2::Algorithm::Argon2id, argon2::Version::V0x13,
                match Params::new(m_cost, t_cost, p_cost, Some(AES_KEYLENGTH)) {
                    Ok(val) => val,
                    Err(e) => {
                        eprintln!("Could not initialize Argon2id parameters: {}", e.to_string());
                        return FencerExitCode::ArgonError;
                    },
                }
            );
            
            let mut argon_output = [0u8; AES_KEYLENGTH];
            if let Err(e) = argon2instance.hash_password_into(args.password.as_bytes(), salt, &mut argon_output) {
                eprintln!("Error deriving key from password: {}", e.to_string());
                return FencerExitCode::ArgonError;
            }

            let (first_buffer_part, last_buffer_part) = whole_buffer.split_at_mut(this_layout.get_content_start_index());

            let nonce = &first_buffer_part
                [this_layout.get_nonce_start_index() .. this_layout.get_nonce_end_index()];

            let (cyphertext, tag) = last_buffer_part.split_at_mut(
                this_layout.get_auth_tag_start_index() // Where we want to split
                - this_layout.get_content_start_index() // Start index of last_buffer_part
            );

            let mut cyphertext_vec = unsafe {
                Vec::from_raw_parts(cyphertext.as_mut_ptr(),
                    this_layout.get_content_end_index() - this_layout.get_content_start_index(),
                    this_layout.get_content_end_index() - this_layout.get_content_start_index())
            };

            if let Err(e) = Aes256Gcm::new(&argon_output.into()).decrypt_in_place_detached(
                nonce.into(), &[0; 0], &mut cyphertext_vec, aes_gcm::aead::generic_array::GenericArray::from_slice(tag)
            ) {
                eprintln!("Failed to decrypt data: {}", e.to_string());
                eprintln!("Is the password correct?");
                mem::forget(cyphertext_vec);
                return FencerExitCode::AesError;
            }

            if let Err(e) = fs::write(&output_file, &cyphertext_vec) {
                eprintln!("Could not write to output file \"{}\": {}", output_file, e.to_string());
                mem::forget(cyphertext_vec);
                return FencerExitCode::OutputFileWriteError;
            }

            mem::forget(cyphertext_vec);
            return FencerExitCode::Success;
        }
    }

}

fn gen_argon2id_instance<'key>(m_cost: Option<u32>, t_cost: Option<u32>, p_cost: Option<u32>, out_len: Option<usize>)
    -> Result<Argon2<'key>, FencerExitCode> {
    let default_params = &Params::default();
            
    let m_cost = m_cost.unwrap_or_else(|| default_params.m_cost());
    let t_cost = t_cost.unwrap_or_else(|| default_params.t_cost());
    let p_cost = p_cost.unwrap_or_else(|| default_params.p_cost());
    let out_len = if out_len == None {default_params.output_len()} else {out_len};

    let custom = Argon2::new(
        argon2::Algorithm::Argon2id, argon2::Version::V0x13,
        match Params::new(m_cost, t_cost, p_cost, out_len) {
            Ok(val) => val,
            Err(e) => {
                eprintln!("Could not instantiate Argon2 instance with those parameters:");
                eprintln!("m_cost: {}, t_cost: {}, p_cost: {}, output length: {:?}", m_cost, t_cost, p_cost, out_len);
                eprint!("Error: {}", e.to_string());
                return Err(FencerExitCode::ArgonError);
            }
        });

    /*
    let params = custom.params();
    dbg!("Argon2id parameters:");
    dbg!(params.m_cost());
    dbg!(params.t_cost());
    dbg!(params.p_cost());
    dbg!(params.block_count());
    */

    Ok(custom)
}

fn gen_key_from_argon2id_with_random_salt(instance: &Argon2, key: &[u8], salt_buf: &mut [u8], output_buf: &mut [u8])
    -> Result<(), FencerExitCode> {
    if let Err(e) = OsRng.try_fill_bytes(salt_buf) {
        eprintln!("Failed to generate random salt for Argon2id: {}", e.to_string());
        return Err(FencerExitCode::RngError);
    }

    if let Err(e) = instance.hash_password_into(key, salt_buf, output_buf) {
        eprintln!("Error deriving key from password: {}", e.to_string());
        return Err(FencerExitCode::ArgonError);
    }

    return Ok(());
}

fn handle_io_paths_enc(input_file: &String, output_file: Option<String>, force: bool)
    -> Result<String, FencerExitCode> {
    let output_file = if output_file.is_none() {
        let ret = input_file.clone() + ".encrypted";
        eprintln!("No output file specified. Using {}.", ret);
        ret
    } else {
        unsafe { output_file.unwrap_unchecked() }
    };

    check_force(&output_file, force)?;
    Ok(output_file)
}

fn handle_io_paths_dec(input_file: &String, output_file: Option<String>, force: bool)
    -> Result<String, FencerExitCode> {
    let output_file = if output_file.is_none() {
        let ret = if input_file.ends_with(".encrypted") {
            input_file[0 .. input_file.len() - 10].to_owned()
        } else {
            input_file.clone() + ".decrypted"
        };
        eprintln!("No output file specified. Using {}.", ret);
        ret
    } else {
        unsafe { output_file.unwrap_unchecked() }
    };

    check_force(&output_file, force)?;
    Ok(output_file)
}

fn check_force(output_file: &String, force: bool) -> Result<(), FencerExitCode> {
    if !force && match fs::exists(output_file) {
        Ok(res) => res,
        Err(e) => {
            eprintln!("Could not determine whether output file exists: {}", e.to_string());
            eprintln!("Pass --force to ignore and create the file.");
            return Err(FencerExitCode::OutputFileMaybeExists);
        },
    } {
        eprintln!("Output file already exists. Pass option --force to overwrite.");
        return Err(FencerExitCode::OutputFileExists);
    } else {
        return Ok(());
    }
}

fn gen_buffer(size: usize) -> Vec<u8> {
    let mut buffer: Vec<u8> = Vec::with_capacity(size);
    unsafe { buffer.set_len(size); } // Avoids unnecessary overwrite
    buffer
}

fn read_from_buffer_u8(buffer: &[u8]) -> Result<u8, FencerExitCode> {
    let ret: Result<[u8; 1], _> = buffer.try_into();
    match ret {
        Ok(val) => Ok(u8::from_be_bytes(val)),
        Err(e) => {
            eprintln!("Could not turn slice into u8: {}", e.to_string());
            Err(FencerExitCode::ImplementationError)
        }
    }
}
fn read_from_buffer_u16(buffer: &[u8]) -> Result<u16, FencerExitCode> {
    let ret: Result<[u8; 2], _> = buffer.try_into();
    match ret {
        Ok(val) => Ok(u16::from_be_bytes(val)),
        Err(e) => {
            eprintln!("Could not turn slice into u16: {}", e.to_string());
            Err(FencerExitCode::ImplementationError)
        }
    }
}
fn read_from_buffer_u32(buffer: &[u8]) -> Result<u32, FencerExitCode> {
    let ret: Result<[u8; 4], _> = buffer.try_into();
    match ret {
        Ok(val) => Ok(u32::from_be_bytes(val)),
        Err(e) => {
            eprintln!("Could not turn slice into u32: {}", e.to_string());
            Err(FencerExitCode::ImplementationError)
        }
    }
}

// Assumes the salt and nonce are already written into the buffer!
fn write_metadata(salt_length: u8, params: &Params, buffer: &mut [u8]) -> Result<(), FencerExitCode> {
    if let Err(e) = buffer[BufferLayout::get_format_start_index() .. BufferLayout::get_format_end_index()]
        .as_mut().write(&VERSION_NUMBER.to_be_bytes()) {
            eprintln!("Error writing version number: {}", e.to_string());
            return Err(FencerExitCode::OutputFileWriteError);
        };

    if let Err(e) = buffer[BufferLayout::get_salt_length_start_index() .. BufferLayout::get_salt_length_end_index()]
        .as_mut().write(&salt_length.to_be_bytes()) {
            eprintln!("Error writing salt length: {}", e.to_string());
            return Err(FencerExitCode::OutputFileWriteError);
        };

    if let Err(e) = buffer[BufferLayout::get_m_cost_start_index() .. BufferLayout::get_m_cost_end_index()]
        .as_mut().write(&params.m_cost().to_be_bytes()) {
            eprintln!("Error writing m cost: {}", e.to_string());
            return Err(FencerExitCode::OutputFileWriteError);
        };

    if let Err(e) = buffer[BufferLayout::get_t_cost_start_index() .. BufferLayout::get_t_cost_end_index()]
        .as_mut().write(&params.t_cost().to_be_bytes()) {
            eprintln!("Error writing t cost: {}", e.to_string());
            return Err(FencerExitCode::OutputFileWriteError);
        };

    if let Err(e) = buffer[BufferLayout::get_p_cost_start_index() .. BufferLayout::get_p_cost_end_index()]
        .as_mut().write(&params.p_cost().to_be_bytes()) {
            eprintln!("Error writing p cost: {}", e.to_string());
            return Err(FencerExitCode::OutputFileWriteError);
        };

    Ok(())
}
