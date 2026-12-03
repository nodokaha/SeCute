//! Debug helper: fetch one URL and print the byte count.

fn main() {
    let url = std::env::args().nth(1).expect("url");
    match secute_newsroom::fetch(&url) {
        Ok(bytes) => println!("{} bytes", bytes.len()),
        Err(e) => println!("error: {e}"),
    }
}
