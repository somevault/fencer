use argon2::{Argon2, Params};

fn main() {
    println!("Hello, world!");

    let custom = Argon2::new(
        argon2::Algorithm::Argon2id, argon2::Version::V0x13,
        Params::new(1024*64, 2, 4, Some(64)).unwrap());
    let params = custom.params();
    println!("Memory cost: {}", params.m_cost());
    println!("Block count: {}", params.block_count());
    println!("Output length: {:?}", params.output_len());
    println!("Parallelism: {}", params.p_cost());
    println!("Iterations: {}", params.t_cost());
    println!("Number of blocks required: {}", params.block_count());

    let password = b"hunter2"; // Bad password; don't actually use!
    let salt = b"example salt"; // Salt should be unique per password

    let mut output_key_material = [0u8; 64]; // Can be any desired size
    match custom.hash_password_into(password, salt, &mut output_key_material) {
        Ok(_) => {
            println!("Done! Data: {:?}", output_key_material)
        },
        Err(e) => println!("Error deriving key: {}", e.to_string()),
    }

}
