//! Pattern search, string references and cross references against a real debuggee.

mod common;

use common::Session;
use cutegdb_core::{DebugEvent, DebugState, Pattern, ReferenceKind};

#[tokio::test]
async fn pause_cancels_an_all_memory_search_without_resuming() {
    let exe = common::fixture("cancel_search", "hello.c", "gcc", &[]).unwrap();
    let mut session = Session::open(&exe, &[]).await;
    session.next_pause().await;
    let debugger = session.dbg.clone();
    let pattern = Pattern::parse("55").unwrap();
    // Poll both on the same task. The start event arrives before the first
    // mapping query completes, without relying on a large target or a sleep.
    let cancel = async {
        while !matches!(session.next_event().await, DebugEvent::MemorySearch(true)) {}
        assert_eq!(session.dbg.state(), DebugState::Paused);
        session.dbg.pause().await.unwrap();
        while !matches!(session.next_event().await, DebugEvent::MemorySearch(false)) {}
    };
    let (result, ()) = tokio::join!(debugger.search_memory(&pattern, None, 100), cancel);
    assert!(result.unwrap().is_empty());
    assert!(session.logs.iter().any(|text| text.contains("Memory search stopped")));
    assert_eq!(debugger.state(), DebugState::Paused);

    // Normal and cancelled searches must both balance the busy notification.
    let hits = debugger.search_memory(&Pattern::parse("??").unwrap(), None, 1).await.unwrap();
    assert_eq!(hits.len(), 1);
    for expected in [true, false] {
        loop {
            if let DebugEvent::MemorySearch(started) = session.next_event().await {
                assert_eq!(started, expected);
                break;
            }
        }
    }
    debugger.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn pattern_search_string_references_and_xrefs() {
    let exe = common::fixture("search_hello64", "hello.c", "gcc", &[]).unwrap();
    let mut s = Session::open(&exe, &[]).await;
    s.next_pause().await;
    s.dbg.run().await.unwrap();
    s.next_pause().await;

    let symbols = s.dbg.symbols();
    let add = symbols.find("search_hello64.add").unwrap();
    let main = symbols.find("search_hello64.main").unwrap();
    let module = symbols.module("search_hello64").unwrap();

    // `push rbp; mov rbp, rsp` starts both functions at -O0.
    let prologue = Pattern::parse("55 48 89 E5").unwrap();
    let in_module = s.dbg.search_memory(&prologue, Some(module.base..module.end), 100).await.unwrap();
    assert!(in_module.contains(&add) && in_module.contains(&main), "{in_module:x?}");
    let everywhere = s.dbg.search_memory(&prologue, None, 10_000).await.unwrap();
    assert!(everywhere.contains(&add) && everywhere.len() >= in_module.len());
    assert_eq!(s.dbg.search_memory(&Pattern::parse("48").unwrap(), None, 5).await.unwrap().len(), 5);
    assert!(
        s.dbg
            .search_memory(&Pattern::parse("DE AD BE EF 13 37 C0 DE").unwrap(), Some(module.base..module.end), 10)
            .await
            .unwrap()
            .is_empty()
    );

    let strings = s.dbg.string_references("search_hello64").await.unwrap();
    // The only string is printf's format: PLT stubs reading GOT pointers do not count.
    assert_eq!(strings.len(), 1, "{strings:x?}");
    let format = &strings[0];
    // The line break is part of the string, shown escaped.
    assert_eq!(format.text, "x=%d\\n");
    assert!(symbols.label(format.from).unwrap().starts_with("search_hello64.main+"));
    assert!(!format.wide);

    let xrefs = s.dbg.references_to(add).await.unwrap();
    assert_eq!(xrefs.len(), 1, "{xrefs:x?}");
    assert_eq!(xrefs[0].kind, ReferenceKind::Call);
    assert!(symbols.label(xrefs[0].from).unwrap().starts_with("search_hello64.main+"));
    assert!(s.dbg.references_to(0x10).await.is_err());

    // Matches across the reads of a large mapping and across two adjacent mappings are found,
    // and a range covering the whole address space only reads what is mapped.
    let marker = [0xC3, 0x1A, 0x5E, 0x7D, 0x90, 0x0B, 0x6E, 0x42];
    let pattern = Pattern::parse("C3 1A 5E 7D 90 0B 6E 42").unwrap();
    let map = s.dbg.memory_map().await.unwrap();
    // Reads go 1 MB at a time from the start of each run of adjacent readable mappings.
    let mut runs: Vec<(u64, u64)> = Vec::new();
    for m in map.iter().filter(|m| m.perms.starts_with('r') && !m.path.starts_with("[vvar")) {
        match runs.last_mut() {
            Some((_, end)) if *end == m.start => *end = m.end,
            _ => runs.push((m.start, m.end)),
        }
    }
    let (run_start, _) = *runs.iter().find(|(start, end)| end - start > 0x10_0010).expect("1 MB of adjacent mappings");
    let adjacent = map
        .windows(2)
        .find(|w| {
            w[0].end == w[1].start
                && w[0].perms.starts_with('r')
                && w[1].perms.starts_with('r')
                && w[0].end != run_start + 0x10_0000
        })
        .expect("two adjacent readable mappings");
    let places = [run_start + 0x10_0000 - 4, adjacent[0].end - 4];
    let mut saved = Vec::new();
    for at in places {
        saved.push(s.dbg.read_memory(at, marker.len()).await.into_iter().map(Option::unwrap).collect::<Vec<u8>>());
        s.dbg.write_memory(at, &marker).await.unwrap();
    }
    let everywhere = s.dbg.search_memory(&pattern, None, 100).await.unwrap();
    assert!(places.iter().all(|p| everywhere.contains(p)), "{everywhere:x?} {places:x?}");
    let started = std::time::Instant::now();
    let whole_space = s.dbg.search_memory(&pattern, Some(0..u64::MAX), 100).await.unwrap();
    assert_eq!(whole_space, everywhere);
    assert!(started.elapsed() < std::time::Duration::from_secs(20), "{:?}", started.elapsed());
    for (at, bytes) in places.iter().zip(&saved) {
        s.dbg.write_memory(*at, bytes).await.unwrap();
    }

    // Patching code invalidates the cached references.
    let call = s.dbg.instruction_at(xrefs[0].from).await.unwrap();
    s.dbg.assemble_at(call.address, "nop", true).await.unwrap();
    assert!(s.dbg.references_to(add).await.unwrap().is_empty());
    s.dbg.stop().await.unwrap();
}
