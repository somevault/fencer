use std::{fs::{self, File}, io::{Read, Write}, mem};

use aes_gcm::{Aes256Gcm, KeyInit, aead::AeadMutInPlace};
use argon2::{Argon2, Params};
use clap::{Parser, Subcommand};
use rand_core::{OsRng, TryRngCore};

/// Simple utility to password-encrypt files using Argon2id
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

struct IndexProvider {
    salt_length: u8,
    input_size: usize
}
#[allow(dead_code)]
impl IndexProvider { // Refer to README for packet structure
    const fn get_format_start_index(&self) -> usize {0}
    const fn get_format_end_index(&self) -> usize {Self::get_format_start_index(&self) + 2}
    const fn get_salt_length_start_index(&self) -> usize {Self::get_format_end_index(&self)}
    const fn get_salt_length_end_index(&self) -> usize {Self::get_salt_length_start_index(&self) + 1}
    const fn get_m_cost_start_index(&self) -> usize {Self::get_salt_length_end_index(&self)}
    const fn get_m_cost_end_index(&self) -> usize {Self::get_m_cost_start_index(&self) + 4}
    const fn get_t_cost_start_index(&self) -> usize {Self::get_m_cost_end_index(&self)}
    const fn get_t_cost_end_index(&self) -> usize {Self::get_t_cost_start_index(&self) + 4}
    const fn get_p_cost_start_index(&self) -> usize {Self::get_t_cost_end_index(&self)}
    const fn get_p_cost_end_index(&self) -> usize {Self::get_p_cost_start_index(&self) + 4}
    const fn get_salt_start_index(&self) -> usize {Self::get_p_cost_end_index(&self)}
    const fn get_salt_end_index(&self) -> usize {Self::get_salt_start_index(&self) + self.salt_length as usize}
    const fn get_nonce_start_index(&self) -> usize {Self::get_salt_end_index(&self)}
    const fn get_nonce_end_index(&self) -> usize {Self::get_nonce_start_index(&self) + 12}
    const fn get_content_start_index(&self) -> usize {Self::get_nonce_end_index(&self)}
    const fn get_content_end_index(&self) -> usize {Self::get_content_start_index(&self) + self.input_size}
    const fn get_auth_tag_start_index(&self) -> usize {Self::get_content_end_index(&self)}
    const fn get_auth_tag_end_index(&self) -> usize {Self::get_auth_tag_start_index(&self) + 16}
    const fn get_whole_size(&self) -> usize {Self::get_auth_tag_end_index(&self)}
}

fn main() {
    let args = Args::parse();

    match args.command {
        Commands::Encrypt {
            input_file, mut output_file, force, password, salt_length,
            memory_cost, time_cost, lanes
        } => {
            if output_file.is_none() {
                output_file = Some(input_file.clone() + ".encrypted");
                println!("No output file specified. Using {}.", output_file.as_ref().unwrap());
            }

            if !force && match fs::exists(output_file.as_ref().unwrap()) {
                Ok(res) => res,
                Err(e) => {
                    println!("Could not determine whether output file exists: {}", e.to_string());
                    println!("Pass --force to ignore and create the file.");
                    return;
                },
            } {
                println!("Output file already exists. Pass option --force to overwrite.");
                return;
            }

            let input_size = std::fs::metadata(&input_file).expect("Could not read size of input file").len() as usize;
            println!("Size of input file: {}", input_size);

            let provider = IndexProvider { salt_length, input_size };

            let mut buffer: Vec<u8> = Vec::with_capacity(provider.get_whole_size());
            unsafe { buffer.set_len(provider.get_whole_size()); } // Avoids unnecessary overwrite

            let mut file_stream = File::open(input_file).expect("File could not be opened");
            file_stream.read_exact(&mut buffer[provider.get_content_start_index() .. provider.get_content_end_index()])
                .expect("Error reading from input file");

            let custom = gen_argon2id_instance(memory_cost, time_cost, lanes, Some(32));

            write_metadata(&provider, salt_length, custom.params(), &mut buffer);

            let mut argon_output = [0u8; 32];
            gen_key_from_argon2id_with_random_salt(
                &custom, password.as_bytes(),
                &mut buffer[provider.get_salt_start_index() .. provider.get_salt_end_index()],
                &mut argon_output
            );

            let (first_buffer_part, last_buffer_part) = buffer.split_at_mut(provider.get_content_start_index());
            let mut nonce = &mut first_buffer_part[provider.get_nonce_start_index() .. provider.get_nonce_end_index()];
            OsRng.try_fill_bytes(&mut nonce).expect("Failed to generate random nonce for AES-GCM");

            let mut content_vec = unsafe {
                // There are a few things that need to be made sure for this to work.
                    // - content_vec must be manually dropped, since it owns memory that is already owned by buffer.
                    // - content_vec must never have its capacity increased, as that would necessitate a reallocation,
                    //   thus freeing memory that is still owned by buffer.
                    //   The capacity must always be sufficient to hold the entire ciphertext generated by Aes256Gcm::encrypt_in_place().
                    // - Conversely, the capacity of content_vec must not be so large that parts of it lie outside of memory area also owned by buffer,
                    //   as that would result in a buffer overflow.
                // All in all, this code's safety rests on the assumption that the authentication tag generated by
                //   Aes256Gcm is always 16 bytes long, and that encrypt_in_place() does not try to reallocate the vector.
                Vec::from_raw_parts(last_buffer_part.as_mut_ptr(), input_size, input_size + 16)
            };

            Aes256Gcm::new(&argon_output.into()).encrypt_in_place(
                (&*nonce).into(), &[0; 0], &mut content_vec
            ).expect("Failed to encrypt data");

            let _ = mem::ManuallyDrop::new(content_vec);

            fs::write(output_file.unwrap(), buffer).expect("Could not write to file");
        },

        Commands::Decrypt { input_file, output_file, force, password } => {
            todo!();
        }
    }

}

fn gen_argon2id_instance<'key>(m_cost: Option<u32>, t_cost: Option<u32>, p_cost: Option<u32>, out_len: Option<usize>) -> Argon2<'key> {
    let default_params = &Params::default();
            
    let m_cost = m_cost.unwrap_or_else(|| default_params.m_cost());
    let t_cost = t_cost.unwrap_or_else(|| default_params.t_cost());
    let p_cost = p_cost.unwrap_or_else(|| default_params.p_cost());
    let out_len = if out_len == None {default_params.output_len()} else {out_len};

    let custom = Argon2::new(
        argon2::Algorithm::Argon2id, argon2::Version::V0x13,
        Params::new(m_cost, t_cost, p_cost, out_len).unwrap());
    let params = custom.params();

    println!("Argon2id parameters:");
    println!("Memory cost: {}", params.m_cost());
    println!("Time cost / number of iterations: {}", params.t_cost());
    println!("Parallelism: {}", params.p_cost());
    println!("Block count / number of blocks required: {}", params.block_count());

    custom
}

fn gen_key_from_argon2id_with_random_salt(instance: &Argon2, key: &[u8], salt_buf: &mut [u8], output_buf: &mut [u8]) {
    OsRng.try_fill_bytes(salt_buf).expect("Failed to generate random salt for Argon2id");
    println!("Salt: {:?}", salt_buf);

    instance.hash_password_into(key, salt_buf, output_buf).expect("Error deriving key");
    println!("Generated key. Data {:?}", output_buf);
}

fn write_into_buffer_u32(num: &u32, buffer: &mut [u8]) {
    buffer[0] = (num & 0xFF >> 24) as u8;
    buffer[1] = (num & 0xFF >> 16) as u8;
    buffer[2] = (num & 0xFF >> 8) as u8;
    buffer[3] = (num & 0xFF >> 0) as u8;
}

fn write_into_buffer_u16(num: &u16, buffer: &mut [u8]) {
    buffer[0] = (num & 0xFF >> 8) as u8;
    buffer[1] = (num & 0xFF >> 0) as u8;
}

fn write_into_buffer_u8(num: &u8, buffer: &mut [u8]) {
    buffer[0] = (num & 0xFF >> 0) as u8;
}

// Assumes the salt and nonce are already written into the buffer!
fn write_metadata(provider: &IndexProvider, salt_length: u8, params: &Params, buffer: &mut [u8]) {
    const VERSION_NUMBER: u16 = 0;
    write_into_buffer_u16(&VERSION_NUMBER, &mut buffer[provider.get_format_start_index() .. provider.get_format_end_index()]);
    write_into_buffer_u8(&salt_length, &mut buffer[provider.get_salt_length_start_index() .. provider.get_salt_length_end_index()]);
    write_into_buffer_u32(&params.m_cost(), &mut buffer[provider.get_m_cost_start_index() .. provider.get_m_cost_end_index()]);
    write_into_buffer_u32(&params.t_cost(), &mut buffer[provider.get_t_cost_start_index() .. provider.get_t_cost_end_index()]);
    write_into_buffer_u32(&params.p_cost(), &mut buffer[provider.get_p_cost_start_index() .. provider.get_p_cost_end_index()]);
}
