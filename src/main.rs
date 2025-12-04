use std::fs;

use aes_gcm::{Aes256Gcm, Key, KeyInit, aead::Aead};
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

            let file_content = fs::read_to_string(input_file).expect("Input file can't be read");

            let custom = gen_argon2id_instance(memory_cost, time_cost, lanes, Some(32));
        
            let mut aes_key = [0u8; 32];
            let mut salt: Vec<u8> = vec![0; salt_length.into()];
            OsRng.try_fill_bytes(&mut salt).expect("Failed to generate random salt for Argon2id");
            println!("Salt: {:?}", salt);

            custom.hash_password_into(password.as_bytes(), &salt, &mut aes_key).expect("Error deriving key");

            println!("Generated key. Data {:?}", aes_key);

            let mut nonce = [0; 12];
            OsRng.try_fill_bytes(&mut nonce).expect("Failed to generate random nonce for AES-GCM");

            let instance = Aes256Gcm::new(&aes_key.into());
            let ciphertext = instance.encrypt(&nonce.into(), file_content.as_bytes())
                .expect("Could not generate ciphertext");
            println!("Generated ciphertext. Data: {:?}", ciphertext);

            fs::write(output_file.unwrap(), ciphertext).expect("Could not write to file");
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
