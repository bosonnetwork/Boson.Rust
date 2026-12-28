// Copyright (c) 2023 -      bosonnetwork.io
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

use clap::{arg, ArgMatches, Command};
use boson::{dht::KadNode, AnnounceCause, AnnounceResult, ImmutableBuilder, Node};

pub(crate) fn command() -> Command {
    Command::new("value")
        .about("Announce an immutable value to the Boson network")
        .arg(arg!(<VALUE> "Value data (string) to announce"))
}

pub(crate) async fn run(matches: &ArgMatches, node: &KadNode) {
    let value = matches.get_one::<String>("VALUE").unwrap();
    announce(node, value).await;
}

pub(crate) async fn announce(node: &KadNode, data: &str) {
    let value = match ImmutableBuilder::new(data.as_bytes()).build() {
        Ok(v) => v,
        Err(e) => {
            red_print!("Error building value: {e}");
            return;
        }
    };

    let valueid = value.id();
    println!(
        "Announcing value {} ({} bytes) ...",
        valueid,
        value.data().len()
    );

    match node.store_value(&value, -1, false).await {
        Ok(result) => report_announce(&format!("Value {valueid}"), &result),
        Err(e) => red_print!("Failed to announce value {}: {}", valueid, e),
    }
}

pub(crate) fn report_announce(what: &str, result: &AnnounceResult) {
    let summary = format!(
        "{what} reached {} of {} nodes ({}).",
        result.acknowledged(),
        result.targets().len(),
        result.status()
    );
    if result.is_announced() {
        green_println!("{summary}");
    } else {
        println!("{summary}");
    }

    for target in result.targets() {
        if !target.is_acknowledged() {
            match target.cause() {
                Some(cause) => println!(
                    "  {}: {} - {}",
                    target.node_id(),
                    target.outcome(),
                    format_cause(cause)
                ),
                None => println!("  {}: {}", target.node_id(), target.outcome()),
            }
        }
    }
}

fn format_cause(cause: &AnnounceCause) -> String {
    match cause.message() {
        Some(msg) => format!("{}: {}", cause.code(), sanitize_peer_detail(msg)),
        None => cause.code().to_string(),
    }
}

fn sanitize_peer_detail(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if ch.is_control() {
            for escaped in ch.escape_default() {
                out.push(escaped);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use boson::{AnnounceOutcome, AnnounceTarget, Id};
    use std::sync::{Arc, Mutex};

    #[test]
    fn report_announce_matches_java_shell_summary() {
        let lines = Arc::new(Mutex::new(Vec::<String>::new()));
        let captured = lines.clone();
        crate::shell::cmds::set_result_output(move |line| {
            captured.lock().unwrap().push(line);
        });

        let empty = AnnounceResult::empty();
        report_announce("Value abc", &empty);

        let ack_id = Id::random();
        let ref_id = Id::random();
        let hostile_id = Id::random();
        let partial = AnnounceResult::of([
            AnnounceTarget::new(ack_id, AnnounceOutcome::Acknowledged, None),
            AnnounceTarget::new(
                ref_id,
                AnnounceOutcome::Refused,
                Some(AnnounceCause::new(301, Some("stale".to_owned()))),
            ),
            AnnounceTarget::new(
                hostile_id,
                AnnounceOutcome::Refused,
                Some(AnnounceCause::new(
                    300,
                    Some("\x1b[2Jspoof\r\nfake line".to_owned()),
                )),
            ),
        ]);
        report_announce("Peer def", &partial);

        let out = lines.lock().unwrap().clone();
        assert_eq!(out[0], "Value abc reached 0 of 0 nodes (NO_TARGETS).");
        assert!(out[1].contains("Peer def reached 1 of 3 nodes (PARTIAL_SUCCESS)."));
        assert_eq!(out[2], format!("  {ref_id}: REFUSED - 301: stale"));
        assert!(!out[3].contains('\x1b'));
        assert!(!out[3].contains('\n'));
        assert!(!out[3].contains('\r'));
        assert_eq!(
            out[3],
            format!("  {hostile_id}: REFUSED - 300: \\u{{1b}}[2Jspoof\\r\\nfake line")
        );
    }
}
