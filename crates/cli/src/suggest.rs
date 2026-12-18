//! Prints rules to review. Nothing is applied.
use anyhow::Result;
use outweir_ai::Verdict;
use outweir_model::RAW_SOCKET;
use outweir_policy::suggest;
use outweir_protocol::Learned;

use crate::secrets;

/// The AI gets no more than this at once, most used first.
const MOST: usize = 60;

pub fn print(list: &[Learned], ai: bool, yes: bool) -> Result<()> {
    let notes = if ai {
        let rows: Vec<(String, String)> = list.iter().take(MOST).map(|l| (l.program.clone(), l.dest.clone())).collect();
        crate::ai::review(&rows, yes)?
    } else {
        vec![]
    };
    println!(
        "# Suggested by `outweir suggest` from what was seen. Delete anything you don't recognise,\n# add the rest to the config, then run `outweir apply FILE`.\n"
    );
    for (n, l) in list.iter().enumerate() {
        println!("# {}  ->  {}, seen {} times", l.who(), l.dest, l.count);
        let note = notes.iter().find(|x| x.number == n);
        if let Some(note) = note {
            println!("# AI, may be wrong: {}. {}", crate::ai::word(note.verdict), note.reason);
        }
        if l.dest == RAW_SOCKET {
            println!("# Enforce mode refuses this. If you trust the program, add it to `packet_programs`.\n");
            continue;
        }
        let Some(mut rule) = suggest(&l.program, &l.place, &l.dest) else {
            println!("# No rule could be written for this one.\n");
            continue;
        };
        if let Some(id) = &l.incident {
            println!("# This destination is part of incident {id}. See `outweir show {id}`.");
            rule.off = Some("Off because data may have been stolen this way.");
        }
        // The AI can only switch a suggestion off, never on.
        if note.is_some_and(|x| x.verdict == Verdict::Suspicious) {
            rule.off = rule.off.or(Some("Off because the AI found it suspicious."));
        }
        println!("{}", rule.text());
    }
    secrets::print()
}
