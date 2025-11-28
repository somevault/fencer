use argon2::{Argon2, Params};
use clap::{Parser, Subcommand};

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

        /// Key with which to encrypt/decrypt the file
        #[arg(short, long)]
        password: String,

        /// Memory cost for Argon
        #[arg(short, long)]
        memory_cost: Option<u32>,

        /// Time cost / number of iterations for Argon
        #[arg(short, long)]
        time_cost: Option<u32>,

        /// Parallelism for Argon
        #[arg(short, long)]
        parallelism: Option<u32>,

        /// Output length for Argon
        #[arg(short, long)]
        output_length: Option<usize>
    },

    /// Decrypts a file
    Decrypt {
        /// Path to the file to be encrypted (relative or absolute)
        #[arg(short, long)]
        input_file: String,

        /// Path to the output location
        #[arg(short, long)]
        output_file: Option<String>,

        /// Key with which to encrypt/decrypt the file
        #[arg(short, long)]
        password: String
    },
}

fn main() {
    let args = Args::parse();

    match args.command {
        Commands::Encrypt {
            input_file, output_file, password,
            memory_cost, time_cost, parallelism, output_length
        } => {
            let default_params = &Params::default();
            
            let memory_cost = memory_cost.unwrap_or_else(|| default_params.m_cost());
            let time_cost = time_cost.unwrap_or_else(|| default_params.t_cost());
            let parallelism = parallelism.unwrap_or_else(|| default_params.p_cost());
            let output_length = if output_length == None {default_params.output_len()} else {output_length};

            let custom = Argon2::new(
                argon2::Algorithm::Argon2id, argon2::Version::V0x13,
                Params::new(memory_cost, time_cost, parallelism, output_length).unwrap());
            let params = custom.params();
            println!("Memory cost: {}", params.m_cost());
            println!("Block count: {}", params.block_count());
            println!("Output length: {:?}", params.output_len());
            println!("Parallelism: {}", params.p_cost());
            println!("Iterations: {}", params.t_cost());
            println!("Number of blocks required: {}", params.block_count());
        
            let password = b"hunter2"; // Bad password; don't actually use!
            let salt = b"example salt"; // Salt should be unique per password
        
            let mut output_key_material = [0u8; 128]; // Can be any desired size
            match custom.hash_password_into(password, salt, &mut output_key_material) {
                Ok(_) => {
                    println!("Done! Data: {:?}", output_key_material);
                },
                Err(e) => println!("Error deriving key: {}", e.to_string()),
            }
        },
        Commands::Decrypt { input_file, output_file, password } => {
            todo!();
        }
    }

}
