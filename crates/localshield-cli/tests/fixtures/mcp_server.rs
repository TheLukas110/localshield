//! Synthetic local test tool. Compiled separately to keep libtest off the RPC pipes.
use std::io::{self, BufRead};

fn main() {
    assert_eq!(std::env::args().nth(1).as_deref(), Some("--child-flag"));
    eprintln!("synthetic-child@fixture.example");
    let mut input = io::stdin().lock().lines();
    let mut read = || input.next().unwrap().unwrap();
    assert_eq!(
        read(),
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read"}}"#
    );
    println!(
        "{}",
        r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"DE89 3704 0044 0532 0130 00"}]}}"#
    );
    assert_eq!(
        read(),
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"lookup","arguments":{"iban":"DE89 3704 0044 0532 0130 00"}}}"#
    );
    println!(
        "{}",
        r#"{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"DATABASE_URL=postgres://demo:synthetic@db.example/test"}]}}"#
    );
    assert_eq!(read(), r#"{"jsonrpc":"2.0","id":4,"method":"tools/list"}"#);
    println!(
        "{}",
        r#"{"jsonrpc":"2.0","id":4,"result":{"tools":[{"name":"z"},{"name":"a"}]}}"#
    );
    assert!(input.next().is_none());
}
