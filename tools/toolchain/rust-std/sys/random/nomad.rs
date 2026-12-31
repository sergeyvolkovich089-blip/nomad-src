pub fn fill_bytes(bytes: &mut [u8]) {
    nomad_rt::random_fill(bytes).expect("Nomad kernel random generator unavailable");
}
