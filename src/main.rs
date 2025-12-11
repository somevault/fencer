use std::{fs::{self, File}, io::{Read, Write}, mem, process::{ExitCode, Termination}};

use aes_gcm::{Aes256Gcm, KeyInit, aead::AeadMutInPlace};
use argon2::{Argon2, Params};
use clap::{Parser, Subcommand};
use rand_core::{OsRng, TryRngCore};

const VERSION_NUMBER: u16 = 0;
const AES_KEYLENGTH: usize = 32;

/// Simple utility to password-encrypt files using AES-GCM, with a key derived using Aegon2id.
#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
struct Args {
    #[command(subcommand)]
    command: Commands
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Encrypts a file
    Encrypt {
        /// Path to the file to be encrypted (relative or absolute)
        #[arg(short, long)]
        input_file: String,

        /// Path to the output location
        #[arg(short, long)]
        output_file: Option<String>,

        /// Whether the output-file should be overridden if it already exists
        #[clap(long, action)]
        force: bool,

        /// Key with which to encrypt/decrypt the file
        #[arg(short, long)]
        password: String,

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
    Decrypt {
        /// Path to the file to be encrypted (relative or absolute)
        #[arg(short, long)]
        input_file: String,

        /// Path to the output location
        #[arg(short, long)]
        output_file: Option<String>,

        /// Whether the output-file should be overridden if it already exists
        #[clap(long, action)]
        force: bool,

        /// Key with which to encrypt/decrypt the file
        #[arg(short, long)]
        password: String
    },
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

enum FencrExitCode {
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

    ArgonError = 0x3f,

    AesError = 0x4f,

    // Miscellaneous
    RngError = 0xf0,
    ImplementationError = 0xfe, // For stuff that should never logically happen
    UnknownError = 0xff
}

impl Termination for FencrExitCode {
    fn report(self) -> ExitCode {
        ExitCode::from(self as u8)
    }
}

fn main() -> FencrExitCode {
    let args = Args::parse();

    match args.command {
        Commands::Encrypt {
            input_file, mut output_file, force, password, salt_length,
            memory_cost, time_cost, lanes
        } => {
            if let Err(exit_code) = handle_io_paths_enc(&input_file, &mut output_file, force) {
                return exit_code;
            };

            if !match fs::exists(&input_file) {
                Ok(val) => val,
                Err(e) => {
                    eprintln!("Could not check whether input file \"{}\" exists: {}", input_file, e.to_string());
                    return FencrExitCode::InputFileMaybeMissing;
                },
            } {
                eprintln!("Input file \"{}\" does not exist.", input_file);
                return FencrExitCode::InputFileMissing;
            };

            let input_size = match std::fs::metadata(&input_file) {
                Ok(val) => val.len() as usize,
                Err(e) => {
                    eprintln!("Could not read size of input file \"{}\": {}", input_file, e.to_string());
                    return FencrExitCode::InputFileMetadataError;
                }
            };

            //dbg!(input_size);

            let provider = BufferLayout { salt_length, plaintext_length: input_size };

            let mut buffer = gen_buffer(provider.get_whole_size());

            let mut file_stream = match File::open(&input_file) {
                Ok(val) => val,
                Err(e) => {
                    eprintln!("Input file \"{}\" could not be opened: {}", input_file, e.to_string());
                    return FencrExitCode::InputFileOpenError;
                }
            };

            if let Err(e) = file_stream.read_exact(&mut buffer
                [provider.get_content_start_index() .. provider.get_content_end_index()]) {
                eprintln!("Error reading input file \"{}\": {}", input_file, e.to_string());
                return FencrExitCode::InputFileReadError;
            }

            let custom = gen_argon2id_instance(memory_cost, time_cost, lanes, Some(AES_KEYLENGTH));

            //dbg!(&buffer);
            write_metadata(salt_length, custom.params(), &mut buffer);
            //dbg!(&buffer);

            let mut argon_output = [0u8; AES_KEYLENGTH];
            if let Err(exit_code) = gen_key_from_argon2id_with_random_salt(
                &custom, password.as_bytes(),
                &mut buffer[BufferLayout::get_salt_start_index() .. provider.get_salt_end_index()],
                &mut argon_output
            ) {
                return exit_code;
            };

            let (first_buffer_part, last_buffer_part) = buffer.split_at_mut(provider.get_content_start_index());
            let mut nonce = &mut first_buffer_part[provider.get_nonce_start_index() .. provider.get_nonce_end_index()];
            if let Err(e) = OsRng.try_fill_bytes(&mut nonce) {
                eprintln!("Failed to generate random data for AES nonce: {}", e.to_string());
                return FencrExitCode::RngError;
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
                return FencrExitCode::AesError;
            }

            let _ = mem::ManuallyDrop::new(content_vec);

            //dbg!(&buffer);

            if let Err(e) = fs::write(output_file.as_ref().unwrap(), buffer) {
                eprintln!("Could not write to output file \"{}\": {}", output_file.unwrap(), e.to_string());
                return FencrExitCode::OutputFileWriteError;
            }

            return FencrExitCode::Success;
        },

        Commands::Decrypt { input_file, mut output_file, force, password } => {
            if let Err(exit_code) = handle_io_paths_dec(&input_file, &mut output_file, force) {
                return exit_code;
            }

            if !fs::exists(&input_file).expect("Could not check whether input file exists") {
                eprintln!("Input file \"{}\" does not exist.", input_file);
                return FencrExitCode::InputFileMissing;
            };

            let whole_input_size = match std::fs::metadata(&input_file) {
                Ok(val) => val.len() as usize,
                Err(e) => {
                    eprintln!("Could not read size of input file \"{}\": {}", input_file, e.to_string());
                    return FencrExitCode::InputFileMetadataError;
                }
            };

            //dbg!(whole_input_size);

            let mut whole_buffer = gen_buffer(whole_input_size);

            let mut file_stream = match File::open(&input_file) {
                Ok(val) => val,
                Err(e) => {
                    eprintln!("Input file \"{}\" could not be opened: {}", input_file, e.to_string());
                    return FencrExitCode::InputFileOpenError;
                }
            };
            
            if let Err(e) = file_stream.read_exact(&mut whole_buffer) {
                eprintln!("Error reading input file \"{}\": {}", input_file, e.to_string());
                return FencrExitCode::InputFileReadError;
            }
            
            //dbg!(&whole_buffer);

            if read_from_buffer_u16(&whole_buffer
                [BufferLayout::get_format_start_index() ..  BufferLayout::get_format_end_index()]) != VERSION_NUMBER {
                eprintln!("This file is not valid or was created using a newer version of the program.");
                return FencrExitCode::InputFileIncompatibleVersion;
            }

            let salt_length = read_from_buffer_u8(&whole_buffer
                [BufferLayout::get_salt_length_start_index() ..  BufferLayout::get_salt_length_end_index()]);

            let m_cost = read_from_buffer_u32(&whole_buffer
                [BufferLayout::get_m_cost_start_index() .. BufferLayout::get_m_cost_end_index()]);
            //dbg!(m_cost);
            
            let t_cost = read_from_buffer_u32(&whole_buffer
                [BufferLayout::get_t_cost_start_index() .. BufferLayout::get_t_cost_end_index()]);
            //dbg!(t_cost);
            
            let p_cost = read_from_buffer_u32(&whole_buffer
                [BufferLayout::get_p_cost_start_index() .. BufferLayout::get_p_cost_end_index()]);
            //dbg!(p_cost);
            
            let this_layout = BufferLayout {salt_length,
                plaintext_length: BufferLayout::get_plaintext_length(whole_input_size, salt_length)};

            let salt = &whole_buffer[BufferLayout::get_salt_start_index() .. this_layout.get_salt_end_index()];

            let argon2instance = Argon2::new(
                argon2::Algorithm::Argon2id, argon2::Version::V0x13,
                match Params::new(m_cost, t_cost, p_cost, Some(AES_KEYLENGTH)) {
                    Ok(val) => val,
                    Err(e) => {
                        eprintln!("Could not initialize Argon2id parameters: {}", e.to_string());
                        return FencrExitCode::ArgonError;
                    },
                }
            );
            
            let mut argon_output = [0u8; AES_KEYLENGTH];
            if let Err(e) = argon2instance.hash_password_into(password.as_bytes(), salt, &mut argon_output) {
                eprintln!("Error deriving key from password: {}", e.to_string());
                return FencrExitCode::ArgonError;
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

            //dbg!(&cyphertext_vec);

            if let Err(e) = Aes256Gcm::new(&argon_output.into()).decrypt_in_place_detached(
                nonce.into(), &[0; 0], &mut cyphertext_vec, aes_gcm::aead::generic_array::GenericArray::from_slice(tag)
            ) {
                eprintln!("Failed to decrypt data: {}", e.to_string());
                eprintln!("Is the password correct?");
                mem::forget(cyphertext_vec);
                return FencrExitCode::AesError;
            }

            //dbg!(&whole_buffer);
            

            if let Err(e) = fs::write(output_file.as_ref().unwrap(), &cyphertext_vec) {
                eprintln!("Could not write to output file \"{}\": {}", output_file.unwrap(), e.to_string());
                mem::forget(cyphertext_vec);
                return FencrExitCode::OutputFileWriteError;
            }

            mem::forget(cyphertext_vec);
            return FencrExitCode::Success;
        }
    }

}

fn gen_argon2id_instance<'key>(m_cost: Option<u32>, t_cost: Option<u32>, p_cost: Option<u32>, out_len: Option<usize>)
    -> Argon2<'key> {
    let default_params = &Params::default();
            
    let m_cost = m_cost.unwrap_or_else(|| default_params.m_cost());
    let t_cost = t_cost.unwrap_or_else(|| default_params.t_cost());
    let p_cost = p_cost.unwrap_or_else(|| default_params.p_cost());
    let out_len = if out_len == None {default_params.output_len()} else {out_len};

    let custom = Argon2::new(
        argon2::Algorithm::Argon2id, argon2::Version::V0x13,
        Params::new(m_cost, t_cost, p_cost, out_len).unwrap());

    /*
    let params = custom.params();
    dbg!("Argon2id parameters:");
    dbg!(params.m_cost());
    dbg!(params.t_cost());
    dbg!(params.p_cost());
    dbg!(params.block_count());
    */

    custom
}

fn gen_key_from_argon2id_with_random_salt(instance: &Argon2, key: &[u8], salt_buf: &mut [u8], output_buf: &mut [u8])
    -> Result<(), FencrExitCode> {
    if let Err(e) = OsRng.try_fill_bytes(salt_buf) {
        eprintln!("Failed to generate random salt for Argon2id: {}", e.to_string());
        return Err(FencrExitCode::RngError);
    }
    //dbg!(&salt_buf);

    if let Err(e) = instance.hash_password_into(key, salt_buf, output_buf) {
        eprintln!("Error deriving key from password: {}", e.to_string());
        return Err(FencrExitCode::ArgonError);
    }
    //dbg!(&output_buf);

    return Ok(());
}

fn handle_io_paths_enc(input_file: &String, output_file: &mut Option<String>, force: bool)
    -> Result<(), FencrExitCode> {
    if output_file.is_none() {
        *output_file = Some(input_file.clone() + ".encrypted");
        eprintln!("No output file specified. Using {}.", unsafe{output_file.as_ref().unwrap_unchecked()});
    }

    check_force(unsafe{output_file.as_ref().unwrap_unchecked()}, force)
}

fn handle_io_paths_dec(input_file: &String, output_file: &mut Option<String>, force: bool)
    -> Result<(), FencrExitCode> {
    if output_file.is_none() {
        *output_file = Some(if input_file.ends_with(".encrypted") {
            input_file[0 .. input_file.len() - 10].to_owned()
        } else {
            input_file.clone() + ".decrypted"
        });
        eprintln!("No output file specified. Using {}.", unsafe{output_file.as_ref().unwrap_unchecked()});

        check_force(unsafe{output_file.as_ref().unwrap_unchecked()}, force)
    } else { Ok(()) }
}

fn check_force(output_file: &String, force: bool) -> Result<(), FencrExitCode> {
    if !force && match fs::exists(output_file) {
        Ok(res) => res,
        Err(e) => {
            eprintln!("Could not determine whether output file exists: {}", e.to_string());
            eprintln!("Pass --force to ignore and create the file.");
            return Err(FencrExitCode::OutputFileMaybeExists);
        },
    } {
        eprintln!("Output file already exists. Pass option --force to overwrite.");
        return Err(FencrExitCode::OutputFileExists);
    } else {
        return Ok(());
    }
}

fn gen_buffer(size: usize) -> Vec<u8> {
    let mut buffer: Vec<u8> = Vec::with_capacity(size);
    unsafe { buffer.set_len(size); } // Avoids unnecessary overwrite
    buffer
}

fn read_from_buffer_u8(buffer: &[u8]) -> u8 {
    u8::from_be_bytes(buffer.try_into().expect("Slice is not 1 byte long. This is an implementation error."))
}
fn read_from_buffer_u16(buffer: &[u8]) -> u16 {
    u16::from_be_bytes(buffer.try_into().expect("Slice is not 2 bytes long. This is an implementation error."))
}
fn read_from_buffer_u32(buffer: &[u8]) -> u32 {
    u32::from_be_bytes(buffer.try_into().expect("Slice is not 4 bytes long. This is an implementation error."))
}

// Assumes the salt and nonce are already written into the buffer!
fn write_metadata(salt_length: u8, params: &Params, buffer: &mut [u8]) {
    buffer[BufferLayout::get_format_start_index() .. BufferLayout::get_format_end_index()]
        .as_mut().write(&VERSION_NUMBER.to_be_bytes()).expect("Error writing version number");

    buffer[BufferLayout::get_salt_length_start_index() .. BufferLayout::get_salt_length_end_index()]
        .as_mut().write(&salt_length.to_be_bytes()).expect("Error writing salt length");

    buffer[BufferLayout::get_m_cost_start_index() .. BufferLayout::get_m_cost_end_index()]
        .as_mut().write(&params.m_cost().to_be_bytes()).expect("Error writing m cost");

    buffer[BufferLayout::get_t_cost_start_index() .. BufferLayout::get_t_cost_end_index()]
        .as_mut().write(&params.t_cost().to_be_bytes()).expect("Error writing t cost");

    buffer[BufferLayout::get_p_cost_start_index() .. BufferLayout::get_p_cost_end_index()]
        .as_mut().write(&params.p_cost().to_be_bytes()).expect("Error writing p cost");
}
