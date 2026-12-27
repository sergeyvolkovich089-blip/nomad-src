/// Says hello to everybody at once, from a thread for each.
pub fn all(names: &[&str]) -> Vec<String> {
    std::thread::scope(|scope| {
        let threads: Vec<_> = names.iter().map(|name| scope.spawn(move || format!("hello, {name}"))).collect();
        threads.into_iter().map(|thread| thread.join().unwrap()).collect()
    })
}
